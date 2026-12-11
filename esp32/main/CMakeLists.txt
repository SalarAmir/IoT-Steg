idf_component_register(
    SRCS "main.c" "ascon_aead128.c"
    INCLUDE_DIRS "."
    REQUIRES esp_wifi esp_event esp_netif nvs_flash lwip esp_timer esp_hw_support
)
