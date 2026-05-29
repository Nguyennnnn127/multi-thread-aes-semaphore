#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <pthread.h>
#include <semaphore.h>
#include <openssl/evp.h>

#define PORT 8080

unsigned char key[16] = "1234567890123456";
unsigned char iv[16]  = "abcdefghijklmnop";

unsigned char plaintext[1024];
unsigned char ciphertext[1024];

int plaintext_len;
int ciphertext_len;

pthread_mutex_t lock;
sem_t encrypt_sem;

int encrypt(unsigned char *plaintext, int plaintext_len, unsigned char *key, unsigned char *iv, unsigned char *ciphertext)
{
    EVP_CIPHER_CTX *ctx;

    int len;
    int ciphertext_len;

    ctx = EVP_CIPHER_CTX_new();

    EVP_EncryptInit_ex(ctx, EVP_aes_128_cbc(), NULL, key, iv);

    EVP_EncryptUpdate(ctx, ciphertext, &len, plaintext, plaintext_len);

    ciphertext_len = len;

    EVP_EncryptFinal_ex(
        ctx,
        ciphertext + len,
        &len);

    ciphertext_len += len;

    EVP_CIPHER_CTX_free(ctx);
    return ciphertext_len;
}

void *encrypt_thread(void *arg)
{
    FILE *fp = fopen("message.txt", "r");

    if (!fp)
    {
        printf("Cannot open message.txt\n");
        pthread_exit(NULL);
    }

    fgets((char *)plaintext,sizeof(plaintext),fp);

    fclose(fp);

    plaintext_len = strlen((char *)plaintext);

    pthread_mutex_lock(&lock);

    ciphertext_len = encrypt( plaintext, plaintext_len, key, iv, ciphertext);

    pthread_mutex_unlock(&lock);

    printf("Encryption completed!\n");

    sem_post(&encrypt_sem);

    pthread_exit(NULL);
}

void *send_thread(void *arg)
{
    sem_wait(&encrypt_sem);

    int sock;

    struct sockaddr_in serv_addr;

    sock = socket(AF_INET, SOCK_STREAM, 0);

    serv_addr.sin_family = AF_INET;
    serv_addr.sin_port = htons(PORT);

    inet_pton(AF_INET,"127.0.0.1",&serv_addr.sin_addr);

    connect(sock,(struct sockaddr *)&serv_addr,sizeof(serv_addr));

    pthread_mutex_lock(&lock);

    send(sock, ciphertext, ciphertext_len, 0);

    pthread_mutex_unlock(&lock);

    printf("Encrypted data sent to server!\n");

    close(sock);

    pthread_exit(NULL);
}

int main()
{
    pthread_t t1, t2;

    pthread_mutex_init(&lock,NULL);

    sem_init( &encrypt_sem, 0, 0);

    pthread_create(&t1, NULL, encrypt_thread, NULL);

    pthread_create(&t2, NULL, send_thread, NULL);

    pthread_join(t1, NULL);
    pthread_join(t2, NULL);

    pthread_mutex_destroy(&lock);
    sem_destroy(&encrypt_sem);
    return 0;
}