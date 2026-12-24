# Critérios Determinísticos dos 4 Gates de Segurança (`Pre-Flight`)

Este documento detalha os parâmetros verificados automaticamente pelo **ROTP Hub v1.1** (`server/tunnel_hub.py`) e pelo **Controlador PCMflash** (`server/pcmflash_controller.py`) antes de liberar qualquer escrita na ECU.

## Gate 1 — Saúde do Túnel (`logs/tunnel_health_cert.json`)

| Status | Condições Exigidas | Operações Liberadas |
|---|---|---|
| **`GREEN`** | WebSocket ativo + Tactrix USB aberto + `0%` perda em 100 pings + `RTT p95 ≤ 15 ms` + `jitter ≤ 5 ms` + `VBATT ≥ 12,50 V` (alerta amarelo `< 12,25 V`) + Dongle USB presente + Driver J2534 registrado | Identificação, Leitura (`Read`), DTC e **Escrita (`Write`)** |
| **`SIM_GREEN`** | Modo Simulador Virtual ativo + `0%` perda | Testes completos ponta a ponta em ECU virtual (sem risco físico) |
| **`YELLOW`** | `VBATT` entre `12,10–12,49 V`, ou `RTT p95` entre `15–35 ms`, ou `jitter > 5 ms`, ou Pre-Flight expirado (`> 5 min`), ou dongle/driver pendente | Somente **Leitura / Diagnóstico** (`Write` **bloqueado**) |
| **`RED`** | Perda de pacotes `> 0%`, `RTT p95 > 35 ms`, `VBATT < 12,10 V`, USB desconectado ou WebSocket offline | **Tudo bloqueado** até corrigir rede/energia |

## Gate 2 — Ambiente Windows Local
- `PCMflash` localizado e acessível.
- Dongle USB de licença conectado e com status `OK` no Windows.
- Driver virtual 32-bit `ROTPPhoneJ2534.dll` registrado em `HKLM\SOFTWARE\WOW6432Node\PassThruSupport.04.04`.
- Regra de Firewall TCP `9254` restrita exclusivamente à sub-rede privada local (`LocalSubnet`).
- Endpoint `/j2534` restrito exclusivamente a `127.0.0.1` (loopback).

## Gate 3 — Auditoria Forense do Arquivo Binário (`.bin`)
- Tamanho físico idêntico ao da Flash da MCU (`2.097.152 bytes` = `2,0 MB` para `TC1767`). Arquivos recortados de `1,5 MB` são bloqueados automaticamente.
- `62/62` blocos de checksum `sum16` íntegros.
- Presença e integridade das regiões de assinatura digital e do banco superior (`0x180000..0x1FFFFF`).
- Assinaturas `SW Version` e `Calibration` compatíveis com a ECU identificada.
- Hash criptográfico `SHA-256` conferido antes do carregamento no PCMflash.

## Gate 4 — Confirmação Humana Obrigatória (`Human-in-the-Loop`)
- O campo `write_armed` inicia em `False` em toda inicialização e retorna automaticamente a `False` no bloco `finally` de toda operação.
- A escrita real só é executada quando `human_confirmed == true` é enviado explicitamente após revisão de:
  1. Arquivo alvo e `SHA-256`;
  2. Módulo `[19]` selecionado e `Verify&Fix CRC = ON`;
  3. Carregador estabilizado plugado na bateria;
  4. Ignição ligada (`ON`) com motor desligado (`OFF`).
