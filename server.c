#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <openssl/evp.h>

#define PORT 8080

unsigned char key[16] = "1234567890123456";
unsigned char iv[16]  = "abcdefghijklmnop";

int decrypt(unsigned char *ciphertext, int ciphertext_len, unsigned char *key, unsigned char *iv,unsigned char *plaintext)
{
    EVP_CIPHER_CTX *ctx;

    int len;
    int plaintext_len;

    ctx = EVP_CIPHER_CTX_new();

    EVP_DecryptInit_ex(ctx, EVP_aes_128_cbc(), NULL, key, iv);

    EVP_DecryptUpdate(ctx, plaintext, &len, ciphertext, ciphertext_len);

    plaintext_len = len;

    EVP_DecryptFinal_ex(ctx, plaintext + len, &len);

    plaintext_len += len;
    EVP_CIPHER_CTX_free(ctx);
    return plaintext_len;
}

int main()
{
    int server_fd;
    int new_socket;

    struct sockaddr_in address;

    int addrlen = sizeof(address);

    unsigned char buffer[1024] = {0};
    unsigned char plaintext[1024] = {0};

    server_fd = socket(AF_INET, SOCK_STREAM, 0);

    address.sin_family = AF_INET;
    address.sin_addr.s_addr = INADDR_ANY;
    address.sin_port = htons(PORT);

    bind(server_fd, (struct sockaddr *)&address, sizeof(address));

    listen(server_fd, 3);

    printf("Server listening on port %d...\n", PORT);

    new_socket = accept(server_fd, (struct sockaddr *)&address,(socklen_t *)&addrlen);

    int valread = read(new_socket, buffer, sizeof(buffer));

    printf("Encrypted data received!\n");

    int decrypted_len = decrypt(buffer, valread, key, iv, plaintext);

    plaintext[decrypted_len] = '\0';

    printf("Decrypted message: %s\n",plaintext);

    close(new_socket);
    close(server_fd);
    return 0;
}