# Release `v1.4` — Mapa ECU (`2,0 MB` PFLASH)

> [!CAUTION]
> **LEIA ANTES DE GRAVAR:** Este arquivo é destinado **exclusivamente** a ECUs com identificação de Hardware, Software e Calibração **100% idênticas** às listadas abaixo. Gravar em uma ECU diferente pode travar o módulo permanentemente.
> **Sempre faça backup completo (`Read`) da sua ECU original antes de qualquer escrita.**

---

## Ficha Técnica & Compatibilidade Obrigatória

| Campo | Valor Exigido (Verifique no `Identification`) |
|---|---|
| **Veículo / Motor** | Hyundai Azera HG 3.0 V6 (`G6DE` · Aspirado MPI) |
| **ECU** | Bosch / Kefico `ME(G)17.9.2` (`TC1767`) |
| **Hardware ID** | `17920002` |
| **SW Version** | `GHG-BB0DQSB0C000` |
| **Calibration ID** | `1792ECAA` |
| **Combustível Alvo** | Gasolina Brasileira Comum / Aditivada (`E32`) de boa procedência |
| **Tamanho Físico Exato** | `2.097.152 bytes` (`2,0 MB` PFLASH completa `TC1767`) |
| **Integridade de Checksums** | `62/62` blocos `sum16` validados + verificação automática `Verify&Fix CRC` |
| **Proteção de Leitura/Escrita** | `TPROT_V10` (requer ferramenta compatível com cálculo/validação de CRC) |

---

## Verificação Criptográfica (`SHA-256`)

| Arquivo | Tamanho | `SHA-256` |
|---|---:|---|
| `Hyundai_Azera_HG_3.0_V6_ME17.9.2_E32_v1.4_2MB.bin` | `2.097.152 B` | `24096d97debcbe117f50c74960e2806d0f38d239d8daa1b4e502d924f4e2cff2` |

Para conferir o arquivo no Windows (PowerShell) antes de gravar:

```powershell
Get-FileHash -Algorithm SHA256 .\Hyundai_Azera_HG_3.0_V6_ME17.9.2_E32_v1.4_2MB.bin
```

O hash exibido deve coincidir **caractere por caractere** com `SHA256SUMS.txt`.

---

## Características Gerais da Versão `v1.4`

- Calibração focada em **eficiência, correção ar/combustível para gasolina `E32` brasileira** e operação limpa contra detonação mesmo sob temperatura elevada de admissão.
- **Todas as proteções de segurança de fábrica preservadas** (detecção de detonação, proteção térmica de motor e catalisador, limites de torque de transmissão automática e limites mecânicos OEM).
- **Zero dados pessoais ou específicos de chassi:** a imagem PFLASH de `2,0 MB` não contém número de chassi (`VIN`) nem chaves do imobilizador (que ficam armazenados separadamente na EEPROM/DFLASH da ECU).

---

## Pré-Requisitos Obrigatórios para Gravação

1. Carregador/fonte automotiva estabilizada conectada à bateria (`VBATT ≥ 12,50 V`, ideal `13,4–13,8 V`).
2. Chave na posição **Ignição ON / Motor DESLIGADO** (consumidores desligados: faróis, ar-condicionado, multimídia).
3. **Backup completo (`Read`)** da ECU original salvo e validado antes da escrita.
4. No **PCMflash**: selecionar **Módulo `[19]` (`Kia/Hyundai: 1.6L, 2.0L, 3.0L ME17.9.2/ME(D)(G)17.9.8`)** com a opção **`Verify&Fix CRC` ATIVADA**.
5. Após concluir a escrita: desligar a ignição (**OFF**) por **15 segundos**, religar (**ON**), confirmar `Identification` e verificar **`0` DTCs** antes da primeira partida.

> [!NOTE]
> Este repositório documenta exclusivamente o **processo de leitura, auditoria e gravação segura** e disponibiliza este binário pronto. Nenhuma ferramenta ou metodologia de engenharia reversa ou construção interna de calibrações é incluída aqui.
