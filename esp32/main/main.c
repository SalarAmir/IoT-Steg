/* IoT-Steg v2 ESP32-WROOM-32D demo firmware.
 * STG2 challenge/freshness, NIST SP 800-232 Ascon-AEAD128,
 * monotonic NVS anti-replay sequence and authenticated ACK.
 * Uses publicly known DEMO KEK; not suitable for deployed security.
 */
#include <stdio.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/time.h>
#include "esp_err.h"
#include "esp_wifi.h"
#include "esp_event.h"
#include "esp_netif.h"
#include "esp_random.h"
#include "esp_timer.h"
#include "nvs.h"
#include "nvs_flash.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "lwip/sockets.h"
#include "ascon_aead128.h"

#define WIFI_SSID "IoT-Steg-Test"
#define WIFI_PASS "iotsteg123"
#define PORT 9000
#define MAX_BMP_BYTES (64U * 1024U)
#define HEADER_BYTES 58
#define FRAME_BYTES 90
#define FRESHNESS_US (10LL * 1000000LL)
#define DEVICE_ID 2
#define SENDER_ID 1

static const uint8_t DEMO_KEK[16]={
  0x00,0x11,0x22,0x33,0x44,0x55,0x66,0x77,
  0x88,0x99,0xaa,0xbb,0xcc,0xdd,0xee,0xff
};
static const uint8_t MAGIC[4]={'S','T','G','2'};
static const uint8_t ACK_SUFFIX[4]={'A','C','K','2'};
static uint8_t session_key[16];
static uint64_t last_sequence=0;

static uint16_t get16be(const uint8_t *p) {return ((uint16_t)p[0]<<8)|p[1];}
static uint32_t get32le(const uint8_t *p) {
  return (uint32_t)p[0]|((uint32_t)p[1]<<8)|((uint32_t)p[2]<<16)|((uint32_t)p[3]<<24);
}
static uint64_t get64be(const uint8_t *p) {
  uint64_t v=0; for(int i=0;i<8;i++) v=(v<<8)|p[i]; return v;
}
static bool send_exact(int fd,const uint8_t *data,size_t n) {
  while(n){int k=send(fd,data,n,0);if(k<=0)return false;data+=k;n-=(size_t)k;}
  return true;
}
static bool read_exact(int fd,uint8_t *data,size_t n) {
  while(n){int k=recv(fd,data,n,0);if(k<=0)return false;data+=k;n-=(size_t)k;}
  return true;
}
static void reject(int fd,const char *reason) {
  printf("[SECURITY] NAK: %s\n",reason);
  (void)send_exact(fd,(const uint8_t *)"NAK",3);
}
static bool load_sequence(void) {
  nvs_handle_t handle;
  esp_err_t err=nvs_open("stg2",NVS_READONLY,&handle);
  if(err==ESP_ERR_NVS_NOT_FOUND) return true;
  if(err!=ESP_OK) return false;
  err=nvs_get_u64(handle,"last_seq",&last_sequence);
  nvs_close(handle);
  return err==ESP_OK||err==ESP_ERR_NVS_NOT_FOUND;
}
static bool store_sequence(uint64_t seq) {
  nvs_handle_t handle;
  if(nvs_open("stg2",NVS_READWRITE,&handle)!=ESP_OK) return false;
  esp_err_t err=nvs_set_u64(handle,"last_seq",seq);
  if(err==ESP_OK) err=nvs_commit(handle);
  nvs_close(handle);
  return err==ESP_OK;
}
static void init_wifi(void) {
  esp_err_t err=nvs_flash_init();
  if(err==ESP_ERR_NVS_NO_FREE_PAGES||err==ESP_ERR_NVS_NEW_VERSION_FOUND){
    ESP_ERROR_CHECK(nvs_flash_erase());err=nvs_flash_init();
  }
  ESP_ERROR_CHECK(err);
  ESP_ERROR_CHECK(esp_netif_init());
  ESP_ERROR_CHECK(esp_event_loop_create_default());
  esp_netif_create_default_wifi_ap();
  wifi_init_config_t cfg=WIFI_INIT_CONFIG_DEFAULT();
  ESP_ERROR_CHECK(esp_wifi_init(&cfg));
  wifi_config_t wifi={.ap={.ssid=WIFI_SSID,.password=WIFI_PASS,.channel=1,
                             .max_connection=4,.authmode=WIFI_AUTH_WPA2_PSK}};
  ESP_ERROR_CHECK(esp_wifi_set_mode(WIFI_MODE_AP));
  ESP_ERROR_CHECK(esp_wifi_set_config(WIFI_IF_AP,&wifi));
  ESP_ERROR_CHECK(esp_wifi_start());
  printf("[WIFI] SSID: %s; AP 192.168.4.1\n",WIFI_SSID);
}

/* Stego bits exist only in 24-bit BGR pixels; do not read BMP row padding. */
static bool extract_frame(const uint8_t *bmp,size_t len,uint8_t frame[FRAME_BYTES]) {
  if(len<54||bmp[0]!='B'||bmp[1]!='M') return false;
  uint32_t off=get32le(bmp+10),dib=get32le(bmp+14);
  int32_t w=(int32_t)get32le(bmp+18),h=(int32_t)get32le(bmp+22);
  uint32_t compression=get32le(bmp+30);
  if(dib<40||w<=0||h==0||bmp[26]!=1||bmp[27]!=0||
     bmp[28]!=24||bmp[29]!=0||compression!=0) return false;
  uint64_t rowbytes=(uint64_t)(uint32_t)w*3;
  uint64_t stride=(rowbytes+3u)&~UINT64_C(3);
  uint64_t rows=h<0?-(int64_t)h:(int64_t)h;
  if(off<54||off>len||stride*rows>len-off||rowbytes*rows<FRAME_BYTES*8) return false;
  memset(frame,0,FRAME_BYTES);
  for(size_t i=0;i<FRAME_BYTES*8;i++) {
    uint64_t pos=(uint64_t)off+((uint64_t)i/rowbytes)*stride+((uint64_t)i%rowbytes);
    frame[i/8]=(uint8_t)((frame[i/8]<<1)|(bmp[pos]&1));
  }
  return true;
}

static bool process_frame(const uint8_t frame[FRAME_BYTES],const uint8_t challenge[16],
                          int64_t issued_us,int fd) {
  if(memcmp(frame,MAGIC,4)!=0||get16be(frame+4)!=FRAME_BYTES||
     get16be(frame+6)!=SENDER_ID||get16be(frame+8)!=DEVICE_ID) {
    reject(fd,"malformed STG2 header");return false;
  }
  uint64_t seq=get64be(frame+10);
  if(seq<=last_sequence){reject(fd,"replayed/nonmonotonic sequence");return false;}
  if(memcmp(frame+26,challenge,16)!=0){reject(fd,"challenge mismatch/replay");return false;}
  if(esp_timer_get_time()-issued_us>FRESHNESS_US){reject(fd,"10 second freshness deadline exceeded");return false;}
  uint8_t new_session[16];
  const uint8_t *nonce=frame+42;
  int64_t decrypt_started=esp_timer_get_time();
  if(!ascon_aead128_decrypt(DEMO_KEK,nonce,frame,HEADER_BYTES,
                            frame+HEADER_BYTES,32,new_session)){
    reject(fd,"Ascon authentication failed");return false;
  }
  int64_t decrypt_us=esp_timer_get_time()-decrypt_started;
  /* On hardware without trusted UTC, authenticated timestamp (bytes 18..25)
   * is retained but checked via 10-second receiver challenge deadline instead.
   * Never claim this alone enforces a global wall-clock timestamp window. */
  if(!store_sequence(seq)){
    memset(new_session,0,sizeof new_session);
    reject(fd,"anti-replay NVS commit failed");return false;
  }
  last_sequence=seq;
  memcpy(session_key,new_session,16);
  memset(new_session,0,sizeof new_session);
  printf("[ASCON] Authenticated. Session key installed; seq=%llu, gateway UTC=%llu\n",
         (unsigned long long)seq,(unsigned long long)get64be(frame+18));
  /* Authenticated ACK under newly established session key, AD binds the header. */
  uint8_t ack_nonce[16],ack_ad[HEADER_BYTES+4],ct_tag[3+16];
  esp_fill_random(ack_nonce,sizeof ack_nonce);
  memcpy(ack_ad,frame,HEADER_BYTES);
  memcpy(ack_ad+HEADER_BYTES,ACK_SUFFIX,4);
  ascon_aead128_encrypt(session_key,ack_nonce,ack_ad,sizeof ack_ad,
                        (const uint8_t *)"ACK",3,ct_tag);
  bool sent=send_exact(fd,(const uint8_t *)"ACK",3)&&
            send_exact(fd,ack_nonce,16)&&send_exact(fd,ct_tag,sizeof ct_tag);
  printf(sent?"[TCP] Authenticated ACK sent\n":"[TCP] Authenticated ACK send failed\n");
  printf("[MONITOR] Decrypt seq=%llu us=%lld\n",
         (unsigned long long)seq,(long long)decrypt_us);
  return sent;
}

static void tcp_server(void) {
  int server=socket(AF_INET,SOCK_STREAM,IPPROTO_IP);
  if(server<0){printf("[TCP] socket failed\n");return;}
  int reuse=1;
  setsockopt(server,SOL_SOCKET,SO_REUSEADDR,&reuse,sizeof reuse);
  struct sockaddr_in addr={.sin_family=AF_INET,.sin_port=htons(PORT),
                            .sin_addr.s_addr=htonl(INADDR_ANY)};
  if(bind(server,(struct sockaddr *)&addr,sizeof addr)<0||listen(server,2)<0){
    printf("[TCP] bind/listen failed\n");close(server);return;
  }
  printf("[TCP] Listening on port %d (STG2)\n",PORT);
  while(true){
    int fd=accept(server,NULL,NULL);
    if(fd<0)continue;
    struct timeval timeout={.tv_sec=12,.tv_usec=0};
    setsockopt(fd,SOL_SOCKET,SO_RCVTIMEO,&timeout,sizeof timeout);
    uint8_t challenge[16],greeting[20];
    esp_fill_random(challenge,sizeof challenge);
    memcpy(greeting,"CHL2",4);memcpy(greeting+4,challenge,16);
    int64_t issued=esp_timer_get_time();
    if(!send_exact(fd,greeting,sizeof greeting)){close(fd);continue;}
    uint8_t sizebuf[4];
    if(!read_exact(fd,sizebuf,4)) {reject(fd,"missing size");close(fd);continue;}
    uint32_t image_size=(uint32_t)sizebuf[0]<<24|(uint32_t)sizebuf[1]<<16|
                        (uint32_t)sizebuf[2]<<8|sizebuf[3];
    if(image_size<54||image_size>MAX_BMP_BYTES){reject(fd,"invalid image size");close(fd);continue;}
    uint8_t *image=malloc(image_size);
    if(!image){reject(fd,"out of memory");close(fd);continue;}
    if(!read_exact(fd,image,image_size)){
      reject(fd,"incomplete BMP");free(image);close(fd);continue;
    }
    uint8_t frame[FRAME_BYTES];
    if(!extract_frame(image,image_size,frame)) reject(fd,"invalid BMP/stego payload");
    else {
      (void)process_frame(frame,challenge,issued,fd);
      printf("[MONITOR] LSB extracted\n");
    }
    free(image);close(fd);
  }
}
void app_main(void) {
  printf("\n=== IoT-Steg ESP32-WROOM-32D / NIST Ascon-AEAD128 / STG2 ===\n");
  init_wifi();
  if(!load_sequence()) {printf("[ERROR] Cannot read replay counter NVS\n");return;}
  printf("[SECURITY] NVS high-water sequence: %llu\n",(unsigned long long)last_sequence);
  tcp_server();
}
