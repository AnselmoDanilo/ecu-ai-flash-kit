# 🧠 Guia Detalhado: Como Funciona a Leitura e Gravação de ECU Assistida por IA

Este documento explica **em profundidade técnica** toda a arquitetura, os protocolos automotivos, as camadas de software, as proteções cibernéticas e o passo a passo operacional de **leitura (`Read`) e gravação (`Write`) segura de uma ECU** utilizando Inteligência Artificial como orquestradora.

> [!NOTE]
> **Limite de Escopo:** Este guia cobre integralmente a engenharia de **comunicação, verificação, segurança de flash e validação pós-escrita**. Ele não descreve nem inclui processos de engenharia reversa ou criação de mapas de calibração.

---

## 1. Visão Arquitetural em 6 Camadas

O desafio clássico ao reprogramar uma ECU via OBD-II (especialmente com PC e carro separados ou sob automação) é eliminar **dois tipos de falha catastrófica**:
1. **Erro Humano / Operacional:** carregar arquivo errado (`1,5 MB` em vez de `2,0 MB`), módulo errado no PCMflash, esquecer `Verify&Fix CRC`, bateria fraca ou gravar sem backup original.
2. **Erro Físico / de Rede:** corrupção de bytes em trânsito, queda de Wi-Fi no meio da gravação, timeout de sessão da ECU (`S3_Server = 5 s`) ou duplicação de blocos de escrita em retentativas.

Para resolver ambos os problemas de forma determinística, o sistema separa responsabilidades em **6 camadas isoladas**:

```mermaid
sequenceDiagram
    autonumber
    actor H as 🙋 Operador Humano
    participant AI as 🤖 Agente de IA (Skill)
    participant CTL as 🎛️ pcmflash_controller.py
    participant PCM as 💾 PCMflash [Mód. 19]
    participant DLL as 🧩 ROTPPhoneJ2534.dll
    participant HUB as 🛰️ ROTP Hub (Porta 9254)
    participant APP as 📱 App Android (Edge)
    participant TAC as 🧰 Tactrix OpenPort 2.0
    participant ECU as 🧠 ECU (CAN 500 kbps)

    Note over HUB: Inicia SEMPRE travado: write_armed = False (READ_ONLY)
    H->>AI: "Prepare leitura / gravação segura"
    AI->>HUB: POST /api/preflight (100 pings + VBATT)
    HUB->>APP: 100× srv_ping + READ_VBATT (Pino 16)
    APP->>TAC: atr 16 (leitura de tensão)
    TAC-->>APP: 13.45 V
    APP-->>HUB: RTT p95 = 5.2 ms | 0% perda | 13.45 V
    HUB-->>AI: tunnel_health_cert.json = GREEN ✅

    AI->>CTL: run_identify() + audit_flash_binary(arquivo.bin)
    CTL->>PCM: Seleciona ROTP + Módulo [19] + Verify&Fix CRC ON
    PCM->>DLL: PassThruWriteMsgs (0x7E0: 0x1A 0x80)
    DLL->>HUB: POST http://127.0.0.1:9254/j2534
    HUB->>APP: WebSocket ROTP/1.1 (SeqID + CRC32)
    APP->>TAC: USB-OTG CDC-ACM
    TAC->>ECU: ISO 15765 (CAN 500 kbps)
    ECU-->>AI: HW 17920002 | SW GHG-BB0DQSB0C000 | Cal 1792ECAA | CVN

    AI->>H: Apresenta Resumo Completo (Arquivo + SHA-256 + GREEN + VBATT)
    H->>AI: "Confirmado! Pode gravar."
    AI->>HUB: POST /api/control/command (action=write_map, human_confirmed=true)
    Note over HUB: Destrava write_armed = True somente agora
    HUB->>CTL: run_write_map() -> PCMflash Write
    Note over APP,ECU: Durante Write: App valida CRC32 + zera RAM + injeta 0x3E 0x80 se rede pausar
    PCM-->>CTL: Erasing -> Transfering -> Verification -> Validation -> Completed successfully
    Note over HUB: Bloco finally restaura write_armed = False automaticamente
    AI->>H: "Concluído! Chave OFF 15s -> ON -> Validar novo CVN e 0 DTCs"
```

---

## 2. O Papel Exato da Inteligência Artificial (O Que Ela Faz vs. O Que Ela NUNCA Faz)

A IA opera guiada pela Skill declarativa [`.agents/skills/ecu-safe-read-write/SKILL.md`](../.agents/skills/ecu-safe-read-write/SKILL.md), que impõe um fluxo rígido de verificação:

### ✅ O que a IA executa de forma autônoma
1. **Auditoria do ambiente no PC:** verifica se `PCMflash`, Dongle USB de licença, Driver J2534 32-bit e regra de Firewall estão prontos.
2. **Orquestração do Pre-Flight:** dispara os 100 pings no túnel, lê a tensão real no Pino 16 OBD-II (`VBATT`) e interpreta o certificado `logs/tunnel_health_cert.json`.
3. **Identificação e Backup (`Read`):** comanda `Identification` e `Read`, validando se a ECU conectada corresponde exatamente ao `Hardware / SW / Calibration` esperado.
4. **Auditoria Forense do Binário:** executa `audit_flash_binary()` para provar matematicamente tamanho (`2.097.152 B`), `62/62` blocos `sum16`, integridade do banco superior e `SHA-256`.
5. **Supervisão em tempo real e pós-gravação:** acompanha fases do log (`Erasing` → `Transfering` → `Verification` → `Validation`), registra screenshots de evidência, solicita o ciclo de ignição (`OFF 15 s → ON`) e confere o novo `CVN` e `0 DTCs`.

### ⛔ O que a IA é tecnicamente IMPEDIDA de fazer
- **Gravar sem autorização humana:** o endpoint `/api/control/command` e a função `run_write_map()` exigem `human_confirmed == True` explícito e rejeitam qualquer tentativa com `write_armed == False` ou `gate_status != "GREEN"`.
- **Gravar arquivo `1,5 MB` ou com checksum quebrado:** o código bloqueia imediatamente antes mesmo de abrir o arquivo no PCMflash.
- **Reiniciar o servidor durante flash ativo:** enquanto `flash_active == True`, comandos concorrentes e `disarm` retornam HTTP `409 Conflict`.

---

## 3. Como Funcionam os Protocolos de Leitura e Gravação

### 3.1. Identificação (`KWP/UDS 0x1A`) e Diagnóstico (`OBD-II / UDS`)
- O `PCMflash` solicita identificação da ECU em `0x7E0` (resposta em `0x7E8`) sobre **ISO 15765-2 (ISO-TP)** a `500 kbps`.
- Retorna: `Hardware`, `ECU`, `SW Version`, `Calibration` e `CVN` (*Calibration Verification Number* — uma assinatura que muda toda vez que o conteúdo gravado muda).

### 3.2. Leitura Completa de Backup (`Read` — `2,0 MB` via Turbo CCP Batch)
- Em ECUs Bosch `ME(G)17.9.2`, a leitura via OBD usa o protocolo **CCP** (*CAN Calibration Protocol*, IDs `0x6A0` / `0x6A1`), que entrega apenas `5 bytes` úteis por quadro CAN.
- Ler `2.097.152 bytes` quadro a quadro pela rede Wi-Fi exigiria `~420.000` viagens de ida e volta (RTT) — levando horas.
- **Solução implementada (`ROTPBridgeCore.cs` + `TactrixUsbDriver.java`):**
  - Quando a DLL virtual J2534 detecta uma sequência `CCP UPLOAD (0x04)` em `0x6A0`, ela dispara uma única macro **`ccp_read_chunk`** pedindo até **`2.500 bytes` (`500` frames CAN)** de uma vez;
  - O smartphone Android executa os 500 ciclos localmente na porta USB-OTG (`< 1 ms` por frame) e devolve o bloco inteiro de `2.500 bytes` em **um único pacote WebSocket**;
  - A DLL alimenta o `PCMflash` a partir da fila local em RAM de forma 100% transparente. Resultado: leitura rápida e estável sem gargalo de rede.

### 3.3. Gravação Segura (`Write` — UDS `0x10 / 0x27 / 0x31 / 0x34 / 0x36 / 0x37 / 0x11`)
Quando autorizado pelo humano e com Gate `GREEN`, o `PCMflash` (Módulo `[19]` + **`Verify&Fix CRC = ON`**) conduz a sequência padrão automotiva:
1. **`0x10 0x02` (`ProgrammingSession`):** coloca a ECU em modo de programação.
2. **`0x27` (`SecurityAccess` Seed/Key):** negociação criptográfica oficial entre o `PCMflash` e a ECU.
3. **`0x31 0x01 0xFF 0x00` (`Erase`):** apaga o setor de Flash alvo.
4. **`0x34` (`RequestDownload`) + múltiplos `0x36` (`TransferData`):** transfere os blocos da imagem validada.
5. **`0x37` (`RequestTransferExit`) + `0x31 0x01 0xFF 0x01` (`Validation`):** a ECU valida todos os checksums/CRC internos.
6. **`0x11 0x01` (`ECUReset`):** reinicia o microcontrolador após o término (`Completed successfully`).

---

## 4. Os 5 Escudos de Segurança Ciberfísica

| # | Escudo | Onde Atua | Ameaça Que Neutraliza |
|---|---|---|---|
| **1** | **Trava `READ_ONLY` Padrão** | `server/tunnel_hub.py` | Impede que qualquer comando acidental envie `0x10 0x02`, `Erase (0x31 FF00)`, `0x34`, `0x36` ou `0x37` em hardware real antes do armamento explícito |
| **2** | **Isolamento Loopback `/j2534` + `ROTP_AUTH_TOKEN`** | `server/tunnel_hub.py` | `/j2534` só aceita conexões de `127.0.0.1` (DLL local); endpoints de controle e WebSocket suportam token secreto (`Bearer` / `X-ROTP-Token`) |
| **3** | **Auditoria Forense `2,0 MB` + `62/62` Checksums** | `server/pcmflash_controller.py` | Rejeita arquivos `1,5 MB` recortados, padding artificial `0x00/0xFF`, checksums corrompidos, SW/Cal incompatíveis ou divergência de `SHA-256` |
| **4** | **Escudo de Borda (`CRC32` + Zeroização + `0x3E 0x80`)** | `TactrixUsbDriver.java` (Android) | Bloqueia qualquer bloco corrompido (`ERR_CRC_MISMATCH 0x99`) **antes** de tocar o barramento CAN, limpa buffers de RAM após envio e injeta `TesterPresent (0x3E 0x80)` a cada `1,5 s` se a rede pausar |
| **5** | ***Grace Window* (`12 s`) + Cache `SeqID` Anti-Replay** | `tunnel_hub.py` + `RotpForegroundService.java` | Se o Wi-Fi piscar no meio de um RPC, o Hub segura a chamada por até `12 s`, o celular reconecta com backoff rápido (`200 ms`) e devolve a resposta em cache sem jamais reexecutar um bloco duas vezes na ECU |

---

## 5. Passo a Passo Técnico Completo de Instalação e Operação

### Etapa A — Preparação Inicial (Apenas 1 vez)
1. **Python no PC Windows:**
   ```powershell
   pip install -r requirements.txt
   ```
2. **Compilar e registrar o Driver Virtual J2534 (32-bit):**
   ```powershell
   powershell -ExecutionPolicy Bypass -File drivers\rotp_j2534_dll\build_dll.ps1
   # Executar como Administrador:
   drivers\rotp_j2534_dll\install_rotp_admin.bat
   ```
   Isso registra `ROTPPhoneJ2534.dll` em `HKLM\SOFTWARE\WOW6432Node\PassThruSupport.04.04` e cria a regra de Firewall TCP `9254` restrita à sub-rede privada (`LocalSubnet`).
3. **Compilar e instalar o App Android `ROTP Cockpit`:**
   ```powershell
   # Com ANDROID_HOME e JAVA_HOME configurados:
   powershell -ExecutionPolicy Bypass -File android-edge\build_apk.ps1
   adb install -r android-edge\ROTP-Cockpit-debug.apk
   ```
   No celular, toque em **"Sem Sleep"** para liberar o app da otimização de bateria do Android.

### Etapa B — Sessão de Leitura ou Gravação
1. **No PC:** defina o token local (opcional, recomendado) e suba o Hub:
   ```powershell
   $env:ROTP_AUTH_TOKEN = "troque-por-um-segredo-local"
   python server\tunnel_hub.py
   ```
   O console exibirá automaticamente o IP local do seu PC (ex.: `ws://<IP_LOCAL>:9254/ws/tunnel`).
2. **No Carro:**
   - Conecte o carregador estabilizado na bateria;
   - Ligue apenas a ignição (**`ON`**, motor desligado, consumidores desligados);
   - Plugue o **Tactrix OpenPort 2.0** na porta OBD-II e no smartphone via cabo **USB-OTG**;
   - Abra o **ROTP Cockpit**, informe `<IP_LOCAL>:9254` e toque em **CONECTAR**.
3. **Pre-Flight:** rode `.\scripts\run_preflight_check.ps1` (ou peça à IA via Skill `ecu-safe-read-write`) e confirme **`GREEN`**.
4. **Identificação + Backup (`Read`):** sempre identifique a ECU e garanta seu backup original `2,0 MB` antes de qualquer escrita.
5. **Escrita (`Write`):** confirme o relatório de auditoria (`SHA-256`, `62/62` checksums, `Verify&Fix CRC = ON`) e dê sua autorização explícita.
6. **Pós-Gravação:** desligue a chave (`OFF`) por **15 segundos**, religue (`ON`), confirme novo `CVN` + `0` DTCs e acompanhe a primeira partida.

---

## 6. Protocolo de Contingência em Caso de Falha

Se qualquer erro ocorrer **após** a mensagem `Erasing area 1`:
1. **MANTENHA A IGNIÇÃO LIGADA (`ON`)** — não gire a chave para `OFF`!
2. **MANTENHA O CARREGADOR DE BATERIA LIGADO.**
3. **NÃO mate o `tunnel_hub.py`** nem desconecte o cabo USB do Tactrix enquanto o app tenta reconectar na *Grace Window*.
4. Assim que o túnel restabelecer, retente o `Write` com o arquivo verificado (ou com o seu backup original de `2,0 MB`).
5. Em cenário extremo de perda total de comunicação OBD, a recuperação é feita fora do carro (modo *Bench/Boot*) gravando o backup original de `2,0 MB` com ferramenta compatível com sinais GPT.
