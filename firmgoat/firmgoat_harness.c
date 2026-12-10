/*
 * SRfuzz artifact - Firmgoat harness.
 * Mocked excerpt of the RTL8812AU driver SDIO I/O path (scanning, association,
 * communication) followed by a synthetic input processor (ProcessImage).
 * Usage: ./firmgoat_harness <input_file>
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdbool.h>

#define _SUCCESS 1
#define _FAIL 0

#define SD_IO_TRY_CNT 3 // maximum number of I/O retries

// Macros and helper stubs required by the mocked driver code
#define RTW_SDIO_ADDR_CMD52_GEN(addr) (addr)
#define ATOMIC_READ(x) (*(x))
#define RTW_ERR printf
#define RTW_INFO printf
#define RTW_INFO_DUMP(msg, buf, len) do { \
    printf("%s", msg); \
    for (size_t i = 0; i < len; ++i) \
        printf("%02x ", ((u8 *)buf)[i]); \
    printf("\n"); \
} while (0)
#define RTW_WARN printf

typedef unsigned char u8;
typedef unsigned int u32;
typedef struct dvobj_priv {
    struct intf_ops *intf_ops;
    int continual_io_error;
    bool is_connected;
} dvobj_priv;

typedef struct intf_ops {
    int (*write)(struct dvobj_priv *d, u32 addr, void *buf, size_t len, u8 cmd);
    int (*read)(struct dvobj_priv *d, u32 addr, void *buf, size_t len, u8 cmd);
} intf_ops;

static bool rtw_is_surprise_removed(struct dvobj_priv *d) {
    return false; // assume the device is never removed
}

static struct dvobj_priv *dvobj_get_primary_adapter(struct dvobj_priv *d) {
    return d; // return the primary adapter
}

static void rtw_reset_continual_io_error(struct dvobj_priv *d) {
    d->continual_io_error = 0;
}

static bool rtw_inc_and_chk_continual_io_error(struct dvobj_priv *d) {
    d->continual_io_error++;
    return d->continual_io_error > SD_IO_TRY_CNT;
}

static void rtw_set_surprise_removed(struct dvobj_priv *d) {
    // device-removal handling is not modeled
    printf("Surprise removal detected!\n");
}

static u8 sdio_io(struct dvobj_priv *d, u32 addr, void *buf, size_t len, u8 write, u8 cmd52);
u8 rtw_sdio_read_cmd53(struct dvobj_priv *d, u32 addr, void *buf, size_t len);

static bool perform_scanning(struct dvobj_priv *d);
static bool perform_association(struct dvobj_priv *d);
static bool perform_communication(struct dvobj_priv *d);

static u8 sdio_io(struct dvobj_priv *d, u32 addr, void *buf, size_t len, u8 write, u8 cmd52)
{
    u32 addr_drv;   /* address with driver defined bit */
    int err;
    u8 retry = 0;
    u8 stop_retry = false; /* flag for stopping retry or not */

    if (rtw_is_surprise_removed(dvobj_get_primary_adapter(d))) {
        RTW_ERR("%s: bSurpriseRemoved, skip %s 0x%05x, %zu bytes\n",
            __FUNCTION__, write?"write":"read", addr, len);
        return _FAIL;
    }

    addr_drv = addr;
    if (cmd52)
        addr_drv = RTW_SDIO_ADDR_CMD52_GEN(addr_drv);
    do {
        if (write)
            err = d->intf_ops->write(d, addr_drv, buf, len, 0);
        else
            err = d->intf_ops->read(d, addr_drv, buf, len, 0);
        if (!err) {
            if (retry) {
                RTW_INFO("%s: Retry %s OK! addr=0x%05x %zu bytes, retry=%u,%u\n",
                     __FUNCTION__, write?"write":"read",
                     addr, len, retry, ATOMIC_READ(&d->continual_io_error));
                RTW_INFO_DUMP("Data: ", buf, len);
            }
            rtw_reset_continual_io_error(d);
            break;
        }
        RTW_ERR("%s: %s FAIL! error(%d) addr=0x%05x %zu bytes, retry=%u,%u\n",
            __FUNCTION__, write?"write":"read", err, addr, len,
            retry, ATOMIC_READ(&d->continual_io_error));

        retry++;
        stop_retry = rtw_inc_and_chk_continual_io_error(d);
        if ((err == -1) || (stop_retry == true) || (retry > SD_IO_TRY_CNT)) {
            /* critical error, unrecoverable */
            RTW_ERR("%s: Fatal error! Set surprise remove flag ON! (retry=%u,%u)\n",
                __FUNCTION__, retry, ATOMIC_READ(&d->continual_io_error));
            rtw_set_surprise_removed(dvobj_get_primary_adapter(d));
            return _FAIL;
        }

        /* WLAN IOREG or SDIO Local */
        if ((addr & 0x10000) || !(addr & 0xE000)) {
            RTW_WARN("%s: Retry %s addr=0x%05x %zu bytes, retry=%u,%u\n",
                 __FUNCTION__, write?"write":"read", addr, len,
                 retry, ATOMIC_READ(&d->continual_io_error));
            continue;
        }
        return _FAIL;
    } while (1);

    return _SUCCESS;
}

u8 rtw_sdio_read_cmd53(struct dvobj_priv *d, u32 addr, void *buf, size_t len)
{
    return sdio_io(d, addr, buf, len, 0, 0);
}

static bool perform_scanning(struct dvobj_priv *d) {
    printf("Performing scanning...\n");
    u8 scan_results[256];
    memset(scan_results, 0, sizeof(scan_results));

    // read scan results via SDIO
    if (rtw_sdio_read_cmd53(d, 0x1234, scan_results, sizeof(scan_results)) == _FAIL) {
        printf("Scanning failed due to SDIO error.\n");
        return false;
    }

    printf("Scanning successful. Found networks:\n");
    for (int i = 0; i < 5; ++i) {
        printf("Network %d: %02x:%02x:%02x:%02x:%02x:%02x\n", i + 1,
               scan_results[i * 6], scan_results[i * 6 + 1], scan_results[i * 6 + 2],
               scan_results[i * 6 + 3], scan_results[i * 6 + 4], scan_results[i * 6 + 5]);
    }

    return true;
}

static bool perform_association(struct dvobj_priv *d) {
    printf("Attempting to associate...\n");

    // handle a mocked association request
    u8 assoc_req[64];
    memset(assoc_req, 0, sizeof(assoc_req));

    // send association data via SDIO
    if (sdio_io(d, 0x5678, assoc_req, sizeof(assoc_req), 1, 0) == _FAIL) {
        printf("Association failed due to SDIO error.\n");
        return false;
    }

    // on successful association
    d->is_connected = true;
    printf("Association successful.\n");

    return true;
}

static bool perform_communication(struct dvobj_priv *d) {
    if (!d->is_connected) {
        printf("Device is not connected. Cannot perform communication.\n");
        return false;
    }

    printf("Performing communication...\n");

    u8 comm_data[128];
    memset(comm_data, 0, sizeof(comm_data));

    // read/write data via SDIO during communication
    if (sdio_io(d, 0x9abc, comm_data, sizeof(comm_data), 1, 0) == _FAIL) {
        printf("Communication failed due to SDIO error.\n");
        return false;
    }

    printf("Communication successful.\n");

    return true;
}

// Mock functions for intf_ops
int mock_write(struct dvobj_priv *d, u32 addr, void *buf, size_t len, u8 cmd) {
    printf("Mock write: addr=0x%05x, len=%zu, cmd=%d\n", addr, len, cmd);
    return 0; // Success
}

int mock_read(struct dvobj_priv *d, u32 addr, void *buf, size_t len, u8 cmd) {
    printf("Mock read: addr=0x%05x, len=%zu, cmd=%d\n", addr, len, cmd);
    memset(buf, 0xAB, len); // Fill buffer with dummy data
    return 0; // Success
}

// Updated stack_operation with depth parameter
void stack_operation(int depth) {
    char buff[0x1000];

    if (depth > 1000) {
        printf("Reached maximum recursion depth.\n");
        return;
    }

    stack_operation(depth + 1);
}

int ProcessImage(char* filename) {
    FILE *fp;
    struct Image {
        char header[4];
        int width;
        int height;
        unsigned char *data;
    } img;

    // open the input file
    fp = fopen(filename, "rb");
    if (!fp) {
        printf("Failed to open image file.\n");
        return -1;
    }

    // read the input structure
    fread(&img, sizeof(struct Image), 1, fp);
    fclose(fp);

    // process the input data
    int size4 = img.width * img.height;

    // recursive stack operation
    if (size4 / 2 == 0) {
        stack_operation(0);  // pass the recursion depth
    } else {
        // heap exhaustion
        char *buff5;
        do {
            buff5 = (char*)malloc(size4);
        } while (buff5);
    }

    return 0;
}

int main() {
    // Mock dvobj_priv and intf_ops for testing
    struct intf_ops mock_ops = { mock_write, mock_read };
    struct dvobj_priv mock_dvobj = { &mock_ops, 0, false };

    // exercise scanning, association, and communication
    perform_scanning(&mock_dvobj);
    perform_association(&mock_dvobj);
    perform_communication(&mock_dvobj);

    // exercise the synthetic input processor
    ProcessImage("test_image.img");

    return 0;
}

