#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <stdint.h>

/* ==========================================================
   SHA-256 (sua implementação original, levemente adaptada)
   ========================================================== */

#define ROTR(x,n) (((x) >> (n)) | ((x) << (32 - (n))))
#define CH(x,y,z) (((x) & (y)) ^ (~(x) & (z)))
#define MAJ(x,y,z) (((x) & (y)) ^ ((x) & (z)) ^ ((y) & (z)))
#define EP0(x) (ROTR(x,2) ^ ROTR(x,13) ^ ROTR(x,22))
#define EP1(x) (ROTR(x,6) ^ ROTR(x,11) ^ ROTR(x,25))
#define SIG0(x) (ROTR(x,7) ^ ROTR(x,18) ^ ((x) >> 3))
#define SIG1(x) (ROTR(x,17) ^ ROTR(x,19) ^ ((x) >> 10))

typedef struct {
    uint8_t data[64];
    uint32_t datalen;
    unsigned long long bitlen;
    uint32_t state[8];
} SHA256_CTX;

static const uint32_t K[64] = {
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
};

static void sha256_transform(SHA256_CTX *ctx, const uint8_t data[]) {
    uint32_t m[64], a,b,c,d,e,f,g,h,t1,t2;
    for (int i=0,j=0; i < 16; ++i, j+=4)
        m[i] = (data[j]<<24) | (data[j+1]<<16) | (data[j+2]<<8) | data[j+3];
    for (int i=16; i<64; ++i)
        m[i] = SIG1(m[i-2]) + m[i-7] + SIG0(m[i-15]) + m[i-16];

    a=ctx->state[0]; b=ctx->state[1]; c=ctx->state[2]; d=ctx->state[3];
    e=ctx->state[4]; f=ctx->state[5]; g=ctx->state[6]; h=ctx->state[7];

    for (int i=0;i<64;++i) {
        t1 = h + EP1(e) + CH(e,f,g) + K[i] + m[i];
        t2 = EP0(a) + MAJ(a,b,c);
        h = g; g = f; f = e;
        e = d + t1; d = c; c = b; b = a;
        a = t1 + t2;
    }

    ctx->state[0]+=a; ctx->state[1]+=b; ctx->state[2]+=c; ctx->state[3]+=d;
    ctx->state[4]+=e; ctx->state[5]+=f; ctx->state[6]+=g; ctx->state[7]+=h;
}

static void sha256_init(SHA256_CTX *ctx) {
    ctx->datalen = 0;
    ctx->bitlen = 0;
    ctx->state[0]=0x6a09e667; ctx->state[1]=0xbb67ae85; ctx->state[2]=0x3c6ef372; ctx->state[3]=0xa54ff53a;
    ctx->state[4]=0x510e527f; ctx->state[5]=0x9b05688c; ctx->state[6]=0x1f83d9ab; ctx->state[7]=0x5be0cd19;
}

static void sha256_update(SHA256_CTX *ctx, const uint8_t data[], size_t len) {
    for (size_t i=0;i<len;++i) {
        ctx->data[ctx->datalen++] = data[i];
        if (ctx->datalen == 64) {
            sha256_transform(ctx, ctx->data);
            ctx->bitlen += 512;
            ctx->datalen = 0;
        }
    }
}

static void sha256_final(SHA256_CTX *ctx, uint8_t hash[]) {
    uint32_t i = ctx->datalen; /* número de bytes atualmente no buffer */

    /* append the bit '1' to the message */
    ctx->data[i++] = 0x80;

    /* pad with zeros */
    if (i < 56) {
        while (i < 56) ctx->data[i++] = 0x00;
    } else {
        while (i < 64) ctx->data[i++] = 0x00;
        sha256_transform(ctx, ctx->data);
        memset(ctx->data, 0, 56);
    }

    /* append the total message length in bits */
    ctx->bitlen += (unsigned long long)(ctx->datalen) * 8;
    for (int j=0;j<8;++j)
        ctx->data[63-j] = (ctx->bitlen >> (8*j)) & 0xff;
    sha256_transform(ctx, ctx->data);

    for (i=0;i<4;++i)
        for (int j=0;j<8;++j)
            hash[i+(j*4)] = (ctx->state[j] >> (24 - i*8)) & 0xff;
}

/* helper: SHA256 on a raw buffer -> 32 bytes */
static void sha256_buffer(const uint8_t *input, size_t inlen, uint8_t out32[32]) {
    SHA256_CTX ctx;
    sha256_init(&ctx);
    sha256_update(&ctx, input, inlen);
    sha256_final(&ctx, out32);
}

/* helper: convert 32-byte hash to hex string (64 chars + nul) */
static void hash32_to_hex(const uint8_t hash32[32], char out_hex[65]) {
    for (int i=0;i<32;i++)
        sprintf(out_hex + (i*2), "%02x", hash32[i]);
    out_hex[64] = '\0';
}

/* ==========================================================
   HMAC-SHA256 (usa SHA256 acima)
   ========================================================== */

/* chave demo embutida - substitua por keystore em produção */
static const uint8_t HMAC_KEY_EXAMPLE[] = "chave_demo_segura_123";

/* compute HMAC-SHA256 raw 32-byte output */
static void hmac_sha256_raw(const uint8_t *key, size_t keylen,
                            const uint8_t *msg, size_t msglen,
                            uint8_t out32[32]) {
    uint8_t kblock[64];
    uint8_t o_key_pad[64];
    uint8_t i_key_pad[64];
    uint8_t inner_hash[32];
    size_t i;

    /* Step 1: key block */
    memset(kblock, 0, sizeof(kblock));
    if (keylen > 64) {
        /* If key longer than blocksize, hash it first */
        sha256_buffer(key, keylen, kblock);
        /* kblock now has 32 bytes; rest are zero already */
    } else {
        memcpy(kblock, key, keylen);
    }

    /* Step 2: o_key_pad and i_key_pad */
    for (i = 0; i < 64; ++i) {
        i_key_pad[i] = kblock[i] ^ 0x36;
        o_key_pad[i] = kblock[i] ^ 0x5c;
    }

    /* Step 3: inner = H(i_key_pad || msg) */
    {
        SHA256_CTX ctx;
        sha256_init(&ctx);
        sha256_update(&ctx, i_key_pad, 64);
        sha256_update(&ctx, msg, msglen);
        sha256_final(&ctx, inner_hash);
    }

    /* Step 4: out = H(o_key_pad || inner) */
    {
        SHA256_CTX ctx2;
        sha256_init(&ctx2);
        sha256_update(&ctx2, o_key_pad, 64);
        sha256_update(&ctx2, inner_hash, 32);
        sha256_final(&ctx2, out32);
    }
}

/* compute HMAC hex string */
static void hmac_sha256_hex(const uint8_t *key, size_t keylen,
                            const uint8_t *msg, size_t msglen,
                            char out_hex[65]) {
    uint8_t out32[32];
    hmac_sha256_raw(key, keylen, msg, msglen, out32);
    hash32_to_hex(out32, out_hex);
}

/* ==========================================================
   Blockchain structures e funções
   ========================================================== */

typedef struct Block {
    int index;
    char produto[50];
    char itemID[50];
    char evento[100];
    char timestamp[30];
    char hash[65];     /* HMAC-SHA256 hex */
    char prevHash[65];
    struct Block *next;
} Block;

static Block *chain = NULL;

static void timestamp_atual(char *buf, size_t bufsz) {
    time_t now = time(NULL);
    strftime(buf, bufsz, "%d/%m/%Y %H:%M:%S", localtime(&now));
}

/* gerar hash (HMAC) do bloco: usa HMAC com chave de demonstração */
static void gerar_hash(Block *b, char *out_hex) {
    char buffer[512];
    int n = snprintf(buffer, sizeof(buffer), "%s%s%s%s%s",
             b->produto, b->itemID, b->evento, b->timestamp, b->prevHash);
    if (n < 0) n = 0;
    hmac_sha256_hex(HMAC_KEY_EXAMPLE, sizeof(HMAC_KEY_EXAMPLE)-1,
                    (uint8_t*)buffer, (size_t)n, out_hex);
}

static int evento_existe(const char *id, const char *evento) {
    for (Block *tmp = chain; tmp; tmp = tmp->next)
        if (!strcmp(tmp->itemID, id) && !strcmp(tmp->evento, evento))
            return 1;
    return 0;
}

static Block *novo_bloco(const char *itemID_in, const char *evento_in) {
    if (evento_existe(itemID_in, evento_in)) {
        printf("Evento '%s' já registrado para o item '%s'.\n", evento_in, itemID_in);
        return NULL;
    }

    Block *b = malloc(sizeof(Block));
    if (!b) { perror("malloc"); return NULL; }

    /* campos com copia segura */
    strncpy(b->produto, "Placa mãe", sizeof(b->produto)-1);
    b->produto[sizeof(b->produto)-1] = '\0';
    strncpy(b->itemID, itemID_in, sizeof(b->itemID)-1);
    b->itemID[sizeof(b->itemID)-1] = '\0';
    strncpy(b->evento, evento_in, sizeof(b->evento)-1);
    b->evento[sizeof(b->evento)-1] = '\0';
    timestamp_atual(b->timestamp, sizeof(b->timestamp));
    b->next = NULL;

    if (!chain) {
        b->index = 0;
        strncpy(b->prevHash, "0", sizeof(b->prevHash)-1);
        b->prevHash[sizeof(b->prevHash)-1] = '\0';
        chain = b;
    } else {
        Block *t = chain;
        while (t->next) t = t->next;
        b->index = t->index + 1;
        strncpy(b->prevHash, t->hash, sizeof(b->prevHash)-1);
        b->prevHash[sizeof(b->prevHash)-1] = '\0';
        t->next = b;
    }

    gerar_hash(b, b->hash);
    printf("Bloco #%d adicionado.\n", b->index);
    return b;
}

static void listar_blocos(void) {
    if (!chain) {
        printf("Nenhum bloco registrado.\n");
        return;
    }

    for (Block *b = chain; b; b = b->next) {
        printf("\n[%d] %s | ID: %s\nEvento: %s\nData: %s\nHash: %s\nPrev: %s\n",
               b->index, b->produto, b->itemID, b->evento, b->timestamp, b->hash, b->prevHash);
    }
}

/* verificar_cadeia: percorre e checa hashes recalculados e links prevHash */
static int verificar_cadeia(void) {
    if (!chain) {
        printf("Cadeia vazia.\n");
        return 1;
    }

    Block *b = chain;
    int ok = 1;
    while (b) {
        char computed[65];
        gerar_hash(b, computed);
        if (strcmp(computed, b->hash) != 0) {
            printf("INTEGRIDADE FALHOU: bloco #%d (ID=%s) hash mismatch!\n", b->index, b->itemID);
            printf("  armazenado: %s\n  recalculado: %s\n", b->hash, computed);
            ok = 0;
            break;
        }
        if (b->next) {
            if (strcmp(b->next->prevHash, b->hash) != 0) {
                printf("LINK QUEBRADO: bloco #%d -> bloco #%d\n", b->index, b->next->index);
                printf("  bloco #%d hash: %s\n  bloco #%d prevHash: %s\n", b->index, b->hash, b->next->index, b->next->prevHash);
                ok = 0;
                break;
            }
        }
        b = b->next;
    }

    if (ok) {
        printf("Cadeia verificada: OK (nenhuma adulteração detectada).\n");
    }
    return ok;
}

/* simular_burlamento: altera um evento de um bloco por index (sem recalcular hashes) */
static void simular_burlamento(int index, const char *novo_evento) {
    Block *b = chain;
    while (b && b->index != index) b = b->next;
    if (!b) {
        printf("Bloco #%d não encontrado.\n", index);
        return;
    }
    strncpy(b->evento, novo_evento, sizeof(b->evento)-1);
    b->evento[sizeof(b->evento)-1] = '\0';
    printf("Bloco #%d alterado (evento) SEM atualização de hash — isso simula adulteração.\n", index);
}

/* recalcular_cadeia: percorre do primeiro ao último bloco,
   recalcula cada hash com a chave atual e atualiza prevHash dos próximos.
   Isso "corrige" a cadeia, mas somente quem conhece a chave pode gerar hashes válidos. */
static void recalcular_cadeia(void) {
    if (!chain) {
        printf("Cadeia vazia. Nada a recalcular.\n");
        return;
    }

    Block *b = chain;
    char computed[65];

    /* Para o bloco gênese: garantir prevHash correto (mantemos "0") */
    if (b->index == 0) {
        strncpy(b->prevHash, "0", sizeof(b->prevHash)-1);
        b->prevHash[sizeof(b->prevHash)-1] = '\0';
    }

    while (b) {
        /* recalcula hash do bloco atual com o prevHash já ajustado */
        gerar_hash(b, computed);
        /* copia o hash recalculado para o bloco */
        strncpy(b->hash, computed, sizeof(b->hash)-1);
        b->hash[sizeof(b->hash)-1] = '\0';

        /* atualiza prevHash do próximo bloco (se existir) */
        if (b->next) {
            strncpy(b->next->prevHash, b->hash, sizeof(b->next->prevHash)-1);
            b->next->prevHash[sizeof(b->next->prevHash)-1] = '\0';
        }

        b = b->next;
    }

    printf("Recalculo completo: todos os hashes e prevHash atualizados usando a chave atual.\n");
    printf("AVISO: isso torna a cadeia consistente novamente, mas apenas se a chave usada for a correta.\n");
}

/* liberar cadeia */
static void liberar_cadeia(void) {
    Block *b = chain;
    while (b) {
        Block *n = b->next;
        free(b);
        b = n;
    }
    chain = NULL;
}

/* ==========================================================
   Menu e main
   ========================================================== */

int main(void) {
    int opcao;
    char id[50], evento[100];
    do {
        printf("\n1 - Adicionar evento\n2 - Listar cadeia\n3 - Verificar cadeia\n4 - Simular burlamento (alterar bloco)\n5 - Recalcular hashes da cadeia (usar chave)\n0 - Sair\n> ");
        if (scanf("%d", &opcao) != 1) { while (getchar() != '\n'); opcao = -1; }
        getchar(); /* consumir newline */

        if (opcao == 1) {
            printf("ID da placa: ");
            if (!fgets(id, sizeof(id), stdin)) { id[0] = '\0'; }
            id[strcspn(id, "\n")] = 0;

            printf("Evento: ");
            if (!fgets(evento, sizeof(evento), stdin)) { evento[0] = '\0'; }
            evento[strcspn(evento, "\n")] = 0;

            novo_bloco(id, evento);
        } else if (opcao == 2) {
            listar_blocos();
        } else if (opcao == 3) {
            verificar_cadeia();
        } else if (opcao == 4) {
            int idx;
            printf("Índice do bloco a alterar (ex: 0): ");
            if (scanf("%d", &idx) != 1) { printf("Índice inválido.\n"); while (getchar() != '\n'); continue; }
            getchar();
            printf("Novo texto de evento para simular adulteração: ");
            if (!fgets(evento, sizeof(evento), stdin)) { evento[0] = '\0'; }
            evento[strcspn(evento, "\n")] = 0;
            simular_burlamento(idx, evento);
        } else if (opcao == 5) {
            printf("Recalculando hashes (usando a chave embutida)...\n");
            recalcular_cadeia();
        } else if (opcao == 0) {
            printf("Saindo...\n");
        } else {
            printf("Opção inválida.\n");
        }

    } while (opcao != 0);

    liberar_cadeia();
    return 0;
}
