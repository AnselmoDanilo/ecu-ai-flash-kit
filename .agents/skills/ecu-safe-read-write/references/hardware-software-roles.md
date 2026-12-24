# Referência Rápida — Papéis de Hardware e Software

## Hardware Físico

| Equipamento | Papel no Processo | Observação de Segurança |
|---|---|---|
| **PC / Notebook Windows** | Executa o **Agente de IA**, o **ROTP Hub**, o **Driver J2534** e o **PCMflash** | Preferir cabo Ethernet ou Wi-Fi 5 GHz estável; não deixar entrar em suspensão |
| **Dongle USB de Licença** | Autentica o software `PCMflash` no PC Windows | Plugado diretamente em porta USB do PC |
| **Smartphone Android (USB Host / OTG)** | Ponte de borda ao lado do carro (`ROTP Cockpit`): mantém USB ativo, valida `CRC32` e injeta `TesterPresent` | Ativar "Sem Sleep" / exceção de bateria |
| **Cabo Adaptador USB-OTG** | Conecta fisicamente o smartphone Android à interface J2534 | Usar cabo firme, sem folga nos conectores |
| **Interface J2534 (`Tactrix OpenPort 2.0`)** | Traduz USB para barramento automotivo **CAN 500 kbps / ISO 15765** na porta OBD-II | Compatível com leitura/escrita **OBD** (Módulo `[19]`); **não** suporta modo *Bench* com sinais GPT |
| **Carregador / Fonte Automotiva Estabilizada** | Mantém tensão da bateria firme (`≥ 12,5 V`, ideal `13,4–13,8 V`) durante toda a escrita | **Obrigatório** para `Write` (queda de tensão pode corromper Flash) |
| **Rede Wi-Fi Privada / Hotspot Local** | Liga o smartphone dentro do carro ao PC com latência `< 15 ms` e `0%` perda | Usar rede privada + `ROTP_AUTH_TOKEN` |

## Softwares & Componentes

| Software | Onde Roda | Papel Exato |
|---|---|---|
| **Agente de IA + Skill `ecu-safe-read-write`** | PC Windows | Orquestra verificações, lê relatórios técnicos, exige os 4 Gates e impede erros humanos |
| **PCMflash (Módulo `[19]`)** | PC Windows | Software de gravação automotiva: negocia segurança (*Seed/Key*) com a ECU, transfere blocos e valida `Verify&Fix CRC` |
| **Controlador Win32 (`server/pcmflash_controller.py`)** | PC Windows | Opera o PCMflash de forma determinística (sem cliques cegos), audita o `.bin` de `2,0 MB` e salva evidências/screenshots |
| **ROTP Hub v1.1 (`server/tunnel_hub.py`)** | PC Windows | Servidor central: aplica trava `READ_ONLY`, gerencia *Grace Window* (`12 s`), emite `tunnel_health_cert.json` e protege `/j2534` em `127.0.0.1` |
| **Driver Virtual J2534 (`ROTPPhoneJ2534.dll`)** | PC Windows (32-bit) | Faz o PCMflash enxergar o Tactrix conectado ao smartphone como se estivesse plugado diretamente no PC |
| **App Android `ROTP Cockpit` (`android-edge/`)** | Smartphone Android | Mantém a comunicação USB-OTG estável mesmo com tela apagada, valida `CRC32` de cada bloco, zera RAM e envia `TesterPresent (0x3E 0x80)` autônomo |
