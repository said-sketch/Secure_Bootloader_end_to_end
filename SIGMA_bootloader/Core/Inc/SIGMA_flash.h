/*
 * SIGMA_flash.h
 *
 *  Created on: Feb 9, 2026
 *      Author: HP
 */

#ifndef INC_SIGMA_FLASH_H_
#define INC_SIGMA_FLASH_H_

#include "stm32f4xx_hal.h"
#include "SIGMA_ECC_ECDSA.h"

/* ================= MAGIC ================= */
#define BOOT_MAGIC_ADDR     0x2001FFF0U
#define BOOT_MAGIC_VALUE    0xDEADBEEFU

/* ================= MEMORY MAP ================= */
#define APP_ADDRESS         0x08020000UL

/* ================= PROTOCOL ================= */
#define MAX_CHUNK           256U
#define BOOT_ACK            0x79
#define BOOT_ERR            0x1F
#define END_MARKER          0xFFFF

/* ================= STATUS ================= */
typedef enum {
    FLASH_OK    = 0,
    FLASH_ERROR = 1
} FLASH_Status_t;

/* ================= FLASH API ================= */
FLASH_Status_t SIGMA_Flash_Erase (uint32_t start_address);
FLASH_Status_t SIGMA_Flash_Write (uint32_t address, uint8_t *data, uint32_t length);
FLASH_Status_t SIGMA_Flash_Read  (uint32_t address, uint8_t *data, uint32_t length);

/* ================= UART ================= */
uint32_t SIGMA_UART_ReadExact (UART_HandleTypeDef *huart, uint8_t *buf, uint32_t len);
void     SIGMA_Boot_SendAck   (UART_HandleTypeDef *huart);
void     SIGMA_Boot_SendErr   (UART_HandleTypeDef *huart);

/* ================= BOOT PROTOCOL ================= */
void SIGMA_Boot_HandleFlash      (UART_HandleTypeDef *huart);
void SIGMA_Boot_JumpToApplication(uint32_t app_address);

#endif /* INC_SIGMA_FLASH_H_ */

