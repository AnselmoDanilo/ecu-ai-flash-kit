# Especificação Oficial do Protocolo ROTP / RJ2534 v1.1
**(Remote OBD Tunnel Protocol — Edge USB-OTG / WebSerial to SAE J2534-1 Bridge)**

## 1. Visão Geral e Objetivo
O protocolo **ROTP v1.1** padroniza a comunicação resiliente em rede local (LAN) ou túnel seguro entre:
1. **Estação Principal (`Host Node`):** PC Windows executando o software de diagnóstico/gravação (`PCMflash`) com seu dongle de licença através de uma DLL virtual **SAE J2534-1 (`04.04`)** (`ROTPPhoneJ2534.dll`).
2. **Nó de Borda no Veículo (`Vehicle Edge Node`):** Smartphone Android (`ROTP Cockpit`, via USB Host CDC-ACM) ou navegador compatível com **WebSerial** conectado ao adaptador **Tactrix OpenPort 2.0** na porta OBD-II do carro.

---

## 2. Topologia em 5 Camadas

```text
[ESTAÇÃO PRINCIPAL (WINDOWS)]
  Software de Leitura/Gravação (PCMflash + Dongle USB)
        │
        ▼  API C SAE J2534-1 32-bit (PassThruOpen / Connect / ReadMsgs / WriteMsgs / Ioctl)
  DLL Virtual J2534 (ROTPPhoneJ2534.dll -> ROTPBridgeCore.dll)
        │
        ▼  HTTP Loopback Persistente (APENAS 127.0.0.1:9254 / TCP_NODELAY)
[SERVIDOR HUB RESILIENTE (server/tunnel_hub.py — Porta 9254)]
   • Interlock READ_ONLY padrão (write_armed=False)
   • Grace Window (12 s) + Deduplicação Idempotente por SeqID
   • Autenticação opcional via ROTP_AUTH_TOKEN (Bearer / X-ROTP-Token)
        │
        ▼  WebSocket Multiplexado (ws:// em LAN privada ou wss:// sobre túnel TLS)
[NÓ DE BORDA NO VEÍCULO (App Android ROTP Cockpit ou Browser WebSerial)]
   • Validação Atômica CRC32 de Blocos Flash + Zeroização de RAM
   • Keep-Alive Autônomo UDS TesterPresent (0x3E 0x80) contra jitter de rede
   • Batch Pre-Fetch CCP (ccp_read_chunk) na USB local (< 1 ms/frame)
   • Cache LRU de 64 respostas por SeqID (anti-duplicação)
        │
        ▼  USB-OTG CDC-ACM / WebSerial @ 115200 bps (Protocolo "at*" / "ar*" Tactrix)
[INTERFACE TACTRIX OPENPORT 2.0]
        │
        ▼  CAN 2.0B High-Speed (ISO 11898 / ISO 15765 @ 500 kbps — Pinos 6 e 14 OBD-II)
[ECU DO VEÍCULO]
```

---

## 3. Formato de Frame Binário ROTP (`ROTPFrame`)

Envelope binário de **16 bytes de cabeçalho fixo** seguido pelo payload e **4 bytes de CRC32 IEEE 802.3**:

| Offset | Campo | Tamanho | Tipo | Descrição |
| :--- | :--- | :---: | :---: | :--- |
| `0x00` | `magic` | 2 B | `uint8[2]` | Assinatura fixa `0x52 0x4F` (`"RO"`) |
| `0x02` | `version` | 1 B | `uint8` | Versão do protocolo (`0x01`) |
| `0x03` | `flags` | 1 B | `uint8` | Bit 0: `ACK_REQ`, Bit 1: `IS_REPLY`, Bit 2: `ATOMIC_FLASH_BLOCK`, Bit 3: `ZEROIZE_RAM` |
| `0x04` | `opcode` | 2 B | `uint16 LE` | Código da operação J2534 ou Macro de Borda |
| `0x06` | `channel_id` | 2 B | `uint16 LE` | Canal SAE J2534 (`5` = Raw CAN, `6` = ISO15765) |
| `0x08` | `seq_id` | 4 B | `uint32 LE` | Identificador monotônico para correlação e **Deduplicação Anti-Replay** |
| `0x0C` | `payload_len` | 4 B | `uint32 LE` | Tamanho do Payload em bytes (`0` a `65535`) |
| `0x10` | `payload` | `N` B | `bytes` | Dados da mensagem (JSON UTF-8 ou bloco binário) |
| `0x10+N` | `crc32` | 4 B | `uint32 LE` | CRC32 calculado sobre `header (16B) + payload (NB)` |

---

## 4. Tabela de Opcodes (`opcode`)

### 4.1. Gerenciamento de Sessão e Telemetria Pré-Voo (`0x0001..0x000F`)
* `0x0001` (`OP_HELLO`): Handshake inicial informando capacidades e `session_code`.
* `0x0002` (`OP_PING` / `OP_PONG`): Medição contínua de RTT (`ms`), jitter e perda de pacotes.
* `0x0003` (`OP_TELEMETRY`): Telemetria periódica da borda (`vbatt_mv` no Pino 16 OBD-II, estado USB, `fw_version`, contadores de CRC32 e Keep-Alive).

### 4.2. Primitivas SAE J2534-1 (`0x0101..0x010B`)
* `0x0101` (`OP_OPEN`): Inicializa a interface Tactrix (`atz`, `ata`, `ati`).
* `0x0102` (`OP_CLOSE`): Fecha canais CAN e encerra a sessão lógica.
* `0x0103` (`OP_CONNECT`): Abre canal `CH_ISO15765 (6)` e/ou `CH_CAN (5)` na taxa solicitada (ex.: `500000` bps).
* `0x0104` (`OP_DISCONNECT`): Fecha os canais ativos.
* `0x0105` (`OP_START_FILTER`): Configura filtros `FLOW_CONTROL_FILTER` (`ISO15765_FRAME_PAD = 0x40`) ou `PASS_FILTER`.
* `0x0106` (`OP_STOP_FILTER`): Remove filtro de mensagem.
* `0x0107` (`OP_WRITE_MSGS`): Transmite quadros CAN / ISO-TP (sujeito ao interlock `READ_ONLY` e validação `CRC32`).
* `0x0108` (`OP_READ_MSGS`): Lê quadros recebidos na fila da borda.
* `0x0109` (`OP_IOCTL`): Executa `READ_VBATT (0x03)`, `SET_CONFIG (0x02)`, `CLEAR_TX_BUFFER (0x07)`, `CLEAR_RX_BUFFER (0x08)`.
* `0x010A` (`OP_VERSION`): Retorna strings `fw`, `dll` e `api`.

### 4.3. Macros de Aceleração de Borda e Segurança (`0x0201..0x0203`)
* `0x0201` (`OP_CCP_READ_CHUNK`): Agrupa até `500` frames `CCP UPLOAD (0x04)` (`2.500 bytes`) localmente na USB do dispositivo de borda em um único RTT de rede.
* `0x0202` (`OP_ATOMIC_FLASH_WRITE`): Valida o `CRC32` do bloco inteiro em RAM antes de transmitir ao barramento CAN; bloqueia qualquer corrupção com `ERR_CRC_MISMATCH (0x99)` e sobrescreve o buffer em RAM com zeros após o envio.
* `0x0203` (`OP_KEEPALIVE_CONFIG`): Ativa o *watchdog* autônomo `TesterPresent` (`0x02 0x3E 0x80 0x00 0x00 0x00 0x00 0x00`) na borda durante sessões `0x10 0x02` / `0x10 0x03`, evitando timeout `S3_Server` da ECU em microquedas de rede.
