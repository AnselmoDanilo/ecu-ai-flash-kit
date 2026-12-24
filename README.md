# 🚗🤖 ECU AI Flash Kit — Leitura e Gravação Segura de ECU com IA

> **Um kit completo, visual e auditado que mostra como usar Inteligência Artificial como "copiloto de segurança" para ler o backup original e gravar um arquivo pronto na central eletrônica (ECU) do carro — sem risco de cliques errados e com travas automáticas contra falhas.**

---

## 🎯 Explicação Simplificada (Para Leigos — Entenda em 2 Minutos)

Imagine que a **ECU (Central Eletrônica)** é o **cérebro do motor** do carro. Dentro dela existe um chip de memória que guarda um arquivo de software (como o sistema operacional de um celular).

Neste projeto, fazemos **duas operações básicas**:
1. **📖 Leitura (`Read` / Backup):** tirar uma cópia exata e intacta do software que já está dentro do carro (como fazer backup das fotos antes de formatar o celular).
2. **✍️ Gravação (`Write`):** enviar um arquivo pronto e já verificado de volta para a ECU — passando antes por **4 travas de segurança**.

### Onde entra a Inteligência Artificial?
A IA **não "adivinha" nada** e **não grava o carro sozinha**. Ela atua como uma **Torre de Controle de Aviação (Pre-Flight)**:

| Sem IA (processo manual comum) | Com IA + Skill de Segurança (este projeto) |
|---|---|
| Você pode clicar no arquivo errado ou de tamanho errado | A IA confere **tamanho exato, 62 checksums e hash `SHA-256`** automaticamente |
| Uma queda de bateria ou Wi-Fi pode travar a central | O sistema mede **100 pings + voltagem da bateria** e **bloqueia** se algo estiver fora |
| Um clique acidental pode iniciar a gravação antes da hora | O túnel nasce **travado em modo Somente Leitura** (`READ_ONLY`) |
| Fácil esquecer passos depois de gravar | A IA exige **sua confirmação explícita** e guia o pós-gravação passo a passo |

---

## 🗺️ Como Tudo Se Conecta (Visão Visual)

```mermaid
flowchart LR
    subgraph CARRO["🚗 DENTRO DO CARRO"]
        BAT["🔋 Bateria + Carregador<br/>(Energia firme ≥ 12,5 V)"]
        ECU["🧠 ECU do Motor<br/>(Cérebro do carro)"]
        OBD["🔌 Porta OBD-II<br/>(Tomada de diagnóstico)"]
        TAC["🧰 Tactrix OpenPort 2.0<br/>(Tradutor USB ↔ Carro)"]
        CEL["📱 Smartphone Android<br/>(App ROTP Cockpit + Cabo OTG)"]
        BAT -. "Mantém voltagem estável" .-> ECU
        ECU <-->|"Rede CAN 500 kbps"| OBD
        OBD <-->|"Cabo OBD"| TAC
        TAC <-->|"Cabo USB-OTG"| CEL
    end

    subgraph REDE["📶 WI-FI PRIVADO LOCAL"]
        WIFI["🛡️ Túnel ROTP v1.1<br/>CRC32 + Reconexão 12s + Token"]
    end

    subgraph PC["💻 COMPUTADOR WINDOWS"]
        HUB["🛰️ ROTP Hub<br/>(Trava READ_ONLY + Semáforo)"]
        DLL["🧩 Driver Virtual J2534<br/>(Simula cabo direto no PC)"]
        PCM["💾 PCMflash + Dongle USB<br/>(Grava e confere CRC)"]
        AI["🤖 Agente de IA + Skill<br/>(Audita tudo e pede seu OK)"]
        HUB <-->|"Apenas 127.0.0.1"| DLL
        DLL <--> PCM
        AI -->|"Comanda e audita"| HUB
        AI -->|"Lê status e logs"| PCM
    end

    CEL <-->|"WebSocket LAN"| WIFI
    WIFI <-->|"Porta 9254"| HUB
```

---

## 🚦 O "Semáforo de Segurança" (Antes de Gravar Qualquer Byte)

Antes de liberar uma gravação, a IA testa a rede, a bateria, os drivers e o arquivo `.bin`, gerando um semáforo automático:

```mermaid
flowchart TD
    START(["🚀 Iniciar Processo"]) --> CHECK["🔍 Pre-Flight Automático<br/>100 pings · Bateria · Cabo USB · Dongle · Driver"]
    CHECK --> GATE{"🚦 Qual a cor do Semáforo?"}
    GATE -->|"🔴 RED<br/>Perda > 0% ou Bateria < 12,1 V"| STOP1["⛔ TUDO BLOQUEADO<br/>Corrigir Wi-Fi ou carregador"]
    GATE -->|"🟡 YELLOW<br/>Bateria < 12,5 V ou Ping > 15 ms"| READONLY["📖 APENAS LEITURA / DIAGNÓSTICO<br/>Gravação continua travada"]
    GATE -->|"🟢 GREEN<br/>0% perda · Ping ≤ 15 ms · Bateria firme"| AUDIT["🧪 Auditoria do Arquivo .bin<br/>Tamanho 2,0 MB · 62/62 Checksums · SHA-256"]
    AUDIT -->|"❌ Falhou"| STOP2["⛔ ARQUIVO REJEITADO<br/>Nunca chega na ECU"]
    AUDIT -->|"✅ 100% Íntegro"| HUMAN{"🙋 Confirmação Humana<br/>Você revisou e autorizou?"}
    HUMAN -->|"Não"| CANCEL["🔒 Mantém travado em READ_ONLY"]
    HUMAN -->|"Sim, autorizo!"| FLASH["✍️ Destrava -> Grava via PCMflash -> Retrava READ_ONLY"]
    FLASH --> POST["🔄 Pós-Gravação<br/>Chave OFF 15s -> ON -> Conferir ID + 0 Erros (DTC)"]
    POST --> DONE(["✅ Carro Pronto!"])
```

---

## 🛠️ Resumo Rápido das Ferramentas Usadas

> 👉 Veja o catálogo completo com explicações visuais e o que acontece se cada peça falhar em **[docs/FERRAMENTAS_HARDWARE_SOFTWARE.md](./docs/FERRAMENTAS_HARDWARE_SOFTWARE.md)**.

### Ferramentas Físicas (Hardware)
| Peça | Analogia Simples | Papel Exato |
|---|---|---|
| **💻 PC Windows** | Central de comando | Roda a IA, o Hub de segurança, o driver virtual e o PCMflash |
| **🔑 Dongle USB** | Chave física de licença | Libera o funcionamento oficial do software PCMflash no PC |
| **🔌 Tactrix OpenPort 2.0** | Tradutor de idiomas | Converte sinais USB em linguagem eletrônica do carro (`CAN 500 kbps`) |
| **📱 Smartphone Android + Cabo OTG** | Rádio comunicador blindado | Fica no carro ligado ao Tactrix, mantém a conexão viva e protege contra falhas |
| **🔋 Carregador / Fonte de Bateria** | Nobreak do carro | Garante energia constante (`≥ 12,5 V`) para o carro não apagar durante a escrita |
| **📶 Wi-Fi Local Privado** | Ponte sem fio | Conecta o celular no carro ao PC sem precisar atravessar cabos longos |

### Softwares
| Software | Analogia Simples | Papel Exato |
|---|---|---|
| **🤖 Agente de IA + Skill** | Copiloto rigoroso | Segue o checklist, confere hashes/checksums e impede pular etapas |
| **💾 PCMflash (Módulo 19)** | Gravador oficial | Conversa no protocolo criptografado da ECU e valida os checksums |
| **🎛️ Controlador Win32 (`server/pcmflash_controller.py`)** | Braço robótico preciso | Opera os botões do PCMflash por código (sem cliques cegos) e tira prints de prova |
| **🛰️ ROTP Hub (`server/tunnel_hub.py`)** | Porteiro com cadeado | Mantém a trava `READ_ONLY`, testa latência e recupera quedas curtas de Wi-Fi |
| **🧩 Driver Virtual J2534 (`drivers/rotp_j2534_dll/`)** | Cabo USB invisível | Faz o PCMflash enxergar o Tactrix do celular como se estivesse no PC |
| **📲 App Android `ROTP Cockpit` (`android-edge/`)** | Guarda-costas na borda | Checa `CRC32` de cada pacote, limpa a RAM e mantém a ECU acordada (`0x3E 0x80`) |

---

## 📚 Documentação e Conteúdo do Repositório

| Documento / Pasta | Para Quem É | O Que Contém |
|---|---|---|
| **[README.md](./README.md)** *(você está aqui)* | **Leigos e iniciantes** | Explicação visual simplificada de como tudo funciona |
| **[docs/FERRAMENTAS_HARDWARE_SOFTWARE.md](./docs/FERRAMENTAS_HARDWARE_SOFTWARE.md)** | **Todos** | Lista visual detalhada de cada ferramenta física e software + seu papel |
| **[docs/GUIA_DETALHADO_LEITURA_GRAVACAO_IA.md](./docs/GUIA_DETALHADO_LEITURA_GRAVACAO_IA.md)** | **Técnicos e entusiastas** | Arquitetura em 6 camadas, protocolos CAN/UDS/CCP/J2534/ROTP, travas e passo a passo completo |
| **[docs/PROTOCOL_SPEC_ROTP_V1.md](./docs/PROTOCOL_SPEC_ROTP_V1.md)** | **Desenvolvedores** | Especificação formal de frames, opcodes e segurança do protocolo ROTP v1.1 |
| **[.agents/skills/ecu-safe-read-write/SKILL.md](./.agents/skills/ecu-safe-read-write/SKILL.md)** | **Agentes de IA** | **Skill pronta** para ensinar qualquer agente de IA compatível a executar leitura e gravação segura |
| **[releases/v1.4/README.md](./releases/v1.4/README.md)** | **Usuários da ECU compatível** | Binário pronto `v1.4` (`2,0 MB`) + `SHA256SUMS.txt` + ficha de compatibilidade estrita |
| **[SECURITY_AUDIT.md](./SECURITY_AUDIT.md)** | **Auditores e contribuidores** | Mapeamento dos 12 pontos de segurança e resultado da vistoria automatizada deste repositório |

---

## ⚡ Como Testar Sem Risco Nenhum (Modo Simulador Virtual)

Você **não precisa de carro, nem de cabo** para ver o sistema inteiro funcionando:

```powershell
# 1. Instalar dependências Python
pip install -r requirements.txt

# 2. Rodar a bateria automatizada de segurança (trava READ_ONLY, Escudo CRC32, queda de Wi-Fi simulada e auditoria 2,0 MB)
python tests\test_rotp_v11_resilience.py

# 3. Rodar a simulação completa de 8 etapas (ECU virtual + Keep-Alive 0x3E)
python tests\test_full_remap_workflow.py

# 4. Rodar a vistoria automatizada de segurança do repositório
python scripts\security_audit.py
```

---

> [!IMPORTANT]
> **Escopo e Transparência:** Este repositório publica exclusivamente o **código de comunicação/leitura/gravação**, a **Skill de IA**, a **documentação educacional** e a **release binária pronta `v1.4`**. Nenhuma informação sobre engenharia reversa ou criação de mapas está contida aqui.

> [!WARNING]
> **Aviso de Responsabilidade:** Reprogramar uma ECU automotiva envolve risco real de travamento eletrônico se houver queda de energia, incompatibilidade de Hardware/Software ou interrupção durante a escrita. Sempre faça backup completo (`Read`) antes de qualquer alteração e utilize carregador estabilizado. Leia o arquivo [LICENSE](./LICENSE).
