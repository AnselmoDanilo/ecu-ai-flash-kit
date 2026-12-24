---
name: ecu-safe-read-write
description: >-
  Guides an AI agent through safe, deterministic ECU Identification, Backup Reading (Read),
  DTC inspection, and Human-Confirmed Writing (Write) using the ROTP v1.1 remote/local
  J2534 tunnel and PCMflash. Enforces strict Pre-Flash Safety Gates (VBATT, 0% packet loss,
  exact 2.0 MB TC1767 image audit, 62/62 checksums, SHA-256 verification, Verify&Fix CRC ON,
  and mandatory human confirmation) plus post-flash validation and recovery contingencies.
  Use this skill whenever the user asks to connect to an ECU, verify tunnel readiness,
  read a backup, or safely flash a verified binary.
---

# ECU Safe Read & Write Skill (`ROTP v1.1` + `PCMflash`)

Esta skill define o protocolo operacional seguro para um agente de IA conduzir **Identificação, Leitura de Backup (`Read`), Diagnóstico (`DTC`) e Gravação (`Write`)** em uma ECU automotiva (referência: Bosch/Kefico `ME(G)17.9.2` · `TC1767`) usando o túnel resiliente **ROTP v1.1** e o controlador determinístico **`PCMflash`**.

> **Escopo estrito:** esta skill cobre **exclusivamente** a comunicação, auditoria de integridade do arquivo pronto, travas de segurança e gravação/verificação. Ela não cria nem altera calibrações internas.

---

## Regras Invioláveis de Segurança

1. **Backup original obrigatório e imutável:** nunca execute `Write` sem confirmar que existe um backup completo (`2,0 MB`) da ECU original salvo em disco com `SHA-256` validado.
2. **Interlock `READ_ONLY` por padrão:** o servidor `server/tunnel_hub.py` inicia sempre com `write_armed = False`, bloqueando serviços UDS destrutivos (`0x10 0x02`, `0x31 FF00`, `0x34`, `0x36`, `0x37`) até todos os Gates estarem `GREEN`.
3. **Confirmação Humana (`Human-in-the-Loop`) obrigatória:** a IA **jamais** pode armar ou iniciar `Write` sozinha. Exige confirmação explícita do operador após conferir arquivo, `SHA-256`, tensão da bateria (`VBATT`), carregador ligado e ignição em `ON / Motor OFF`.
4. **Regra de ouro durante gravação ativa (`flash_active == true`):** **NUNCA** reinicie o `tunnel_hub.py`, não desconecte o cabo USB/OBD e **não desligue a ignição** enquanto o `Write` estiver em andamento.

---

## Fluxo Passo a Passo

### Passo 1 — Conferir Ferramentas & Subir o Hub ROTP
1. Verifique os papéis de hardware e software em [hardware-software-roles.md](./references/hardware-software-roles.md).
2. No PC Windows, confirme:
   - **PCMflash** instalado (`PCMFLASH_EXE` ou `C:\Program Files (x86)\PCMflash\pcmflash.exe`);
   - **Dongle USB de licença** conectado;
   - **Driver Virtual J2534 32-bit** (`ROTPPhoneJ2534.dll`) compilado (`drivers/rotp_j2534_dll/build_dll.ps1`) e registrado (`install_rotp_admin.bat`).
3. Opcionalmente (recomendado em redes compartilhadas), defina `ROTP_AUTH_TOKEN` antes de iniciar o Hub:
   ```powershell
   $env:ROTP_AUTH_TOKEN = "seu-token-local-forte"
   python server\tunnel_hub.py
   ```
4. No smartphone Android conectado ao **Tactrix OpenPort 2.0 (USB-OTG)** e à porta **OBD-II** do carro (Ignição ON / Motor OFF), conecte o app **ROTP Cockpit** ao IP local do PC na porta `9254`.

---

### Passo 2 — Executar Auditoria `Pre-Flight` (4 Gates Obrigatórios)
Consulte os critérios exatos em [preflight-gates.md](./references/preflight-gates.md) e execute:

```powershell
.\scripts\run_preflight_check.ps1
```

Ou consulte diretamente a API local:
- `POST http://127.0.0.1:9254/api/preflight` (`{"pings": 100}`)
- `GET http://127.0.0.1:9254/api/health` → valida `logs/tunnel_health_cert.json`

**Critério de aprovação para prosseguir:**
- Para **Identificar / Ler (`Read`) / DTC**: `ws_connected = true`, `usb_open = true`, `gate_status` em `GREEN`, `YELLOW` ou `SIM_GREEN`.
- Para **Escrever (`Write`)**: exige obrigatoriamente **`gate_status == "GREEN"`** (`0%` perda, `RTT p95 ≤ 15 ms`, `jitter ≤ 5 ms`, **`VBATT ≥ 12,50 V`** com carregador ligado, dongle presente, driver J2534 registrado).

---

### Passo 3 — Identificar a ECU e Ler Backup (`Read`)
1. Execute **`Identification`** (`POST /api/control/command` com `{"action": "identify"}`):
   - Confirme no log do PCMflash a correspondência exata de **Hardware**, **ECU**, **SW Version** e **Calibration** com o arquivo alvo.
   - Anote o **`CVN`** atual antes de qualquer alteração.
2. Execute **`Read`** (`{"action": "read_backup"}`) se ainda não houver backup original:
   - Valide que o arquivo salvo possui tamanho exato (`2.097.152 bytes` em `TC1767`) e guarde uma cópia imutável com seu hash `SHA-256`.

---

### Passo 4 — Auditoria Forense do Arquivo Antes da Escrita
Antes de pedir autorização para escrever, rode a auditoria do arquivo `.bin` alvo:

```powershell
python server\pcmflash_controller.py
```

Confirme todos os itens:
- [ ] Tamanho físico exato **`2.097.152 bytes`** (`2,0 MB` — rejeitar imediatamente arquivos recortados de `1,5 MB`);
- [ ] **`62/62` blocos de checksum `sum16` válidos**;
- [ ] Integridade do banco superior e assinaturas preservada (zero preenchimento artificial `0x00`/`0xFF`);
- [ ] `SW Version` e `Calibration` compatíveis com o `Identification` lido do carro;
- [ ] `SHA-256` idêntico ao arquivo `SHA256SUMS.txt` da release.

---

### Passo 5 — Confirmação Humana & Execução da Escrita (`Write`)
1. Apresente ao operador um resumo claro contendo:
   - Nome do arquivo + `SHA-256`
   - `Hardware / SW / Calibration` confirmados no carro
   - Módulo PCMflash (`[19]`) + **`Verify&Fix CRC = ON`**
   - Resultado do Pre-Flight (`GREEN`, `RTT p95`, `0%` perda, `VBATT`)
   - Checklist físico: carregador conectado, ignição ON, motor OFF, portas/consumidores desligados.
2. **Aguarde confirmação explícita do usuário.**
3. Somente após o aceite expresso, dispare `POST /api/control/command` com:
   ```json
   {
     "action": "write_map",
     "bin_id": "<id_auditado>",
     "expected_sha256": "<sha256_exato>",
     "human_confirmed": true
   }
   ```
4. Acompanhe a progressão em tempo real:
   `Erasing area 1` → `Transfering area 1` → `Verification` → `Validation` → `Completion` → **`Completed successfully`**.
5. Confirme no log que o interlock voltou automaticamente para **`write_armed = False` (`READ_ONLY`)**.

---

### Passo 6 — Verificação Pós-Gravação (Obrigatória antes de Dirigir)
1. Solicite ao operador: **desligar a ignição (`OFF`) por 15 segundos completos** e religar em **`ON` (motor ainda desligado)**.
2. Execute novamente **`Identification`** e **`Read DTC`**:
   - Confirme resposta limpa da ECU e novo `CVN`;
   - Confirme **`0` DTCs ativos/pendentes** (ou limpe eventuais DTCs transitórios de comunicação e releia).
3. Na primeira partida, observe marcha lenta estável, tensão do alternador (`~13,8–14,4 V`) e ausência de luz de injeção (`MIL OFF`).

---

## Contingência em Caso de Erro Durante `Write`

Se um erro ocorrer após `Erasing area 1`:
1. **NÃO DESLIGUE A IGNIÇÃO.** Manter a ECU ligada preserva a sessão de programação ativa.
2. Mantenha o carregador conectado na bateria.
3. Restabeleça a conexão do túnel (a *Grace Window* de `12 s` + `TesterPresent 0x3E 0x80` na borda já absorvem microquedas automaticamente) e retente o `Write` com o arquivo verificado ou com o backup original.
4. Em último caso (ECU sem resposta OBD), a recuperação é feita em bancada (*Bench/Boot*) usando o **backup original de `2,0 MB`** e interface dedicada com suporte GPT.
