#include <stdio.h>
#include <stdint.h>
#include <stdbool.h>
#include <string.h>
#include <sys/time.h>

#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "esp_wifi.h"
#include "esp_event.h"
#include "esp_netif.h"
#include "nvs_flash.h"
#include "esp_err.h"

#include "lwip/sockets.h"
#include "psa/crypto.h"


#define WIFI_SSID "IoT-Steg-Test"
#define WIFI_PASS "iotsteg123"

#define PORT 9000
#define IMAGE_SIZE 12342
#define PAYLOAD_SIZE 44


// PUBLIC demonstration key only
static const uint8_t KEK[16] = {
    0x00, 0x11, 0x22, 0x33,
    0x44, 0x55, 0x66, 0x77,
    0x88, 0x99, 0xAA, 0xBB,
    0xCC, 0xDD, 0xEE, 0xFF
};

static uint8_t image_buffer[IMAGE_SIZE];
static uint8_t session_key[16];


// ==============================
// 1. Initialize Wi-Fi
// ==============================

static void init_wifi(void)
{
    esp_err_t ret = nvs_flash_init();

    if (ret == ESP_ERR_NVS_NO_FREE_PAGES ||
        ret == ESP_ERR_NVS_NEW_VERSION_FOUND)
    {
        ESP_ERROR_CHECK(nvs_flash_erase());
        ret = nvs_flash_init();
    }

    ESP_ERROR_CHECK(ret);

    ESP_ERROR_CHECK(esp_netif_init());
    ESP_ERROR_CHECK(esp_event_loop_create_default());

    esp_netif_create_default_wifi_ap();

    wifi_init_config_t cfg =
        WIFI_INIT_CONFIG_DEFAULT();

    ESP_ERROR_CHECK(esp_wifi_init(&cfg));

    wifi_config_t wifi_config = {
        .ap = {
            .ssid = WIFI_SSID,
            .password = WIFI_PASS,
            .ssid_len = sizeof(WIFI_SSID) - 1,
            .channel = 1,
            .max_connection = 4,
            .authmode = WIFI_AUTH_WPA2_PSK
        },
    };

    ESP_ERROR_CHECK(
        esp_wifi_set_mode(WIFI_MODE_AP)
    );

    ESP_ERROR_CHECK(
        esp_wifi_set_config(
            WIFI_IF_AP,
            &wifi_config
        )
    );

    ESP_ERROR_CHECK(esp_wifi_start());

    printf("[WIFI] Access point started\n");
    printf("[WIFI] SSID: %s\n", WIFI_SSID);
    printf("[WIFI] IP: 192.168.4.1 (default)\n");
}


// ==============================
// 2. Receive exact number of bytes
// ==============================

static bool receive_exact(
    int client,
    uint8_t *buffer,
    size_t length
)
{
    size_t received = 0;

    while (received < length)
    {
        int result = recv(
            client,
            buffer + received,
            length - received,
            0
        );

        if (result <= 0)
            return false;

        received += result;
    }

    return true;
}


// ==============================
// 3. Extract hidden LSB payload
// ==============================

static bool extract_payload(
    const uint8_t *image,
    size_t image_size,
    uint8_t *payload
)
{
    if (image_size < 54)
        return false;

    if (image[0] != 'B' || image[1] != 'M')
        return false;

    uint32_t offset =
        (uint32_t)image[10] |
        ((uint32_t)image[11] << 8) |
        ((uint32_t)image[12] << 16) |
        ((uint32_t)image[13] << 24);

    if (offset < 54 || offset > image_size)
        return false;

    if (image_size - offset < PAYLOAD_SIZE * 8)
        return false;

    for (int i = 0; i < PAYLOAD_SIZE; i++)
    {
        uint8_t byte = 0;

        for (int j = 0; j < 8; j++)
        {
            uint8_t bit =
                image[offset + i * 8 + j] & 1;

            byte = (byte << 1) | bit;
        }

        payload[i] = byte;
    }

    printf("[LSB] Hidden payload extracted\n");

    return true;
}


// ==============================
// 4. Authenticate and decrypt
// ==============================

static bool decrypt_payload(
    const uint8_t *payload
)
{
    psa_key_attributes_t attributes =
        PSA_KEY_ATTRIBUTES_INIT;

    psa_key_id_t key_id = 0;

    psa_set_key_type(
        &attributes,
        PSA_KEY_TYPE_AES
    );

    psa_set_key_bits(&attributes, 128);

    psa_set_key_usage_flags(
        &attributes,
        PSA_KEY_USAGE_DECRYPT
    );

    psa_set_key_algorithm(
        &attributes,
        PSA_ALG_GCM
    );

    psa_status_t status = psa_import_key(
        &attributes,
        KEK,
        sizeof(KEK),
        &key_id
    );

    psa_reset_key_attributes(&attributes);

    if (status != PSA_SUCCESS)
    {
        printf("[CRYPTO] Key import failed: %ld\n",
               (long)status);

        return false;
    }

    uint8_t recovered_key[16] = {0};
    size_t output_length = 0;

    status = psa_aead_decrypt(
        key_id,
        PSA_ALG_GCM,

        payload,       // Nonce
        12,

        NULL,          // Associated data
        0,

        payload + 12,  // Ciphertext and tag
        32,

        recovered_key,
        sizeof(recovered_key),
        &output_length
    );

    psa_destroy_key(key_id);

    if (status != PSA_SUCCESS ||
        output_length != 16)
    {
        printf("[CRYPTO] Authentication failed: %ld\n",
               (long)status);

        return false;
    }

    memcpy(session_key, recovered_key, 16);

    printf("[CRYPTO] Authentication passed\n");
    printf("[SESSION] Session key installed in RAM\n");

    return true;
}


// ==============================
// 5. Start TCP receiver
// ==============================

static void tcp_server(void)
{
    int server = socket(
        AF_INET,
        SOCK_STREAM,
        IPPROTO_IP
    );

    if (server < 0)
    {
        printf("[TCP] Socket creation failed\n");
        return;
    }

    struct sockaddr_in address = {
        .sin_family = AF_INET,
        .sin_port = htons(PORT),
        .sin_addr.s_addr = htonl(INADDR_ANY)
    };

    if (bind(
        server,
        (struct sockaddr *)&address,
        sizeof(address)
    ) < 0)
    {
        printf("[TCP] Bind failed\n");
        close(server);
        return;
    }

    if (listen(server, 2) < 0)
    {
        printf("[TCP] Listen failed\n");
        close(server);
        return;
    }

    printf("[TCP] Listening on port %d\n", PORT);

    while (1)
    {
        int client = accept(server, NULL, NULL);

        if (client < 0)
        {
            vTaskDelay(pdMS_TO_TICKS(100));
            continue;
        }

        struct timeval timeout = {
            .tv_sec = 10,
            .tv_usec = 0
        };

        setsockopt(
            client,
            SOL_SOCKET,
            SO_RCVTIMEO,
            &timeout,
            sizeof(timeout)
        );

        printf("[TCP] Gateway connected\n");

        uint32_t network_size;
        bool success = false;

        if (receive_exact(
            client,
            (uint8_t *)&network_size,
            4
        ))
        {
            uint32_t image_size =
                ntohl(network_size);

            if (image_size == IMAGE_SIZE)
            {
                if (receive_exact(
                    client,
                    image_buffer,
                    image_size
                ))
                {
                    printf(
                        "[TCP] Image received: %lu bytes\n",
                        (unsigned long)image_size
                    );

                    uint8_t payload[PAYLOAD_SIZE];

                    if (extract_payload(
                        image_buffer,
                        image_size,
                        payload
                    ))
                    {
                        success =
                            decrypt_payload(payload);
                    }
                }
            }
            else
            {
                printf("[TCP] Invalid image size\n");
            }
        }

        const char *response =
            success ? "ACK" : "NAK";

        int sent = 0;

        while (sent < 3)
        {
            int n = send(
                client,
                response + sent,
                3 - sent,
                0
            );

            if (n <= 0)
                break;

            sent += n;
        }

        printf("[TCP] %s %s\n",
               response,
               sent == 3 ? "sent" : "send failed");

        close(client);
    }
}


// ==============================
// 6. Main program
// ==============================

void app_main(void)
{
    printf("\n==========================\n");
    printf("    IoT-Steg ESP32-S2\n");
    printf("==========================\n");

    if (psa_crypto_init() != PSA_SUCCESS)
    {
        printf("[CRYPTO] Initialization failed\n");
        return;
    }

    init_wifi();

    tcp_server();
}