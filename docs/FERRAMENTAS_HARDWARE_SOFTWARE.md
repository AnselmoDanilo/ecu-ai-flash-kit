# 🧰 Guia Visual de Ferramentas Físicas e Softwares

Este guia explica, em linguagem clara e visual, **cada equipamento físico** e **cada programa de computador/celular** usado no processo de leitura e gravação de ECU assistido por Inteligência Artificial — e **por que cada um existe**.

---

## 🔌 Mapa Visual das Conexões Físicas

```mermaid
graph TB
    A["⚡ Tomada 110V/220V"] --> B["🔋 Carregador / Fonte Estabilizada<br/>(13,4 V – 13,8 V)"]
    B --> C["🚗 Bateria do Carro<br/>(Mantém a ECU ligada sem oscilar)"]
    C -. "Alimenta" .-> D["🧠 ECU do Motor<br/>(Módulo Eletrônico)"]
    D <-->|"Fios CAN High / Low<br/>(500 kbps)"| E["🔌 Conector OBD-II<br/>(Embaixo do volante)"]
    E <-->|"Plugue OBD-II"| F["🧰 Interface Tactrix OpenPort 2.0<br/>(Hardware J2534)"]
    F <-->|"Cabo USB + Adaptador OTG"| G["📱 Smartphone Android<br/>(App ROTP Cockpit)"]
    G <-->|"📶 Wi-Fi Privado Local (5 GHz)"| H["💻 PC / Notebook Windows<br/>(Hub + Driver J2534 + PCMflash + IA)"]
    I["🔑 Dongle USB de Licença"] -->|"Porta USB do PC"| H
```

---

## 1️⃣ Ferramentas Físicas (Hardware)

### 1. 💻 PC ou Notebook com Windows
- **O que é (para leigos):** a "sala de controle" onde a Inteligência Artificial e o programa de gravação trabalham juntos.
- **Papel exato no processo:** executa o servidor **ROTP Hub**, o **Driver Virtual J2534 (32-bit)**, o **PCMflash** e o **Agente de IA**.
- **Por que precisa ser Windows:** o padrão automotivo **SAE J2534-1** e o software `PCMflash` utilizam bibliotecas nativas 32-bit (`PassThruSupport.04.04`) do Windows.
- **Se falhar:** prefira deixar o notebook na tomada (com suspensão de tela/energia desativada) e, idealmente, ligado ao roteador por cabo de rede ou Wi-Fi 5 GHz forte.

### 2. 🔑 Dongle USB de Licença (PCMflash)
- **O que é (para leigos):** uma "chave física" parecida com um pen drive que comprova a licença do software de gravação.
- **Papel exato no processo:** libera os módulos do `PCMflash` (como o Módulo `[19]` para leitura/escrita via OBD). Sem ele plugado no PC, o `PCMflash` não abre nem executa operações.
- **Verificação automática:** o sistema detecta automaticamente pelo Windows se o dongle está plugado antes de liberar o Semáforo `GREEN`.

### 3. 🧰 Interface Automotiva `Tactrix OpenPort 2.0` (SAE J2534)
- **O que é (para leigos):** o **tradutor** entre a porta USB e a rede eletrônica do carro. Um adaptador OBD-II comum de Bluetooth (ELM327 barato) serve só para ler falhas lentas; ele **não** consegue gravar uma ECU com segurança.
- **Papel exato no processo:**
  - Fala diretamente no barramento **CAN 2.0B High-Speed (`500 kbps`)** e **ISO 15765 (ISO-TP)** nos pinos 6 e 14 da porta OBD-II;
  - Mede em tempo real a **voltagem da bateria do carro** no Pino 16 (`READ_VBATT`);
  - Transfere blocos grandes de memória em alta velocidade e precisão de tempo.
- **Importante saber:** o Tactrix OpenPort 2.0 funciona muito bem para leitura/escrita **via porta OBD-II** (sem tirar a ECU do carro). Ele **não** possui pinos especiais `GPT1/GPT2` usados em modo bancada (*Bench*) de outras interfaces.

### 4. 📱 Smartphone Android + Cabo Adaptador USB-OTG
- **O que é (para leigos):** um "mini-computador de bolso" que fica dentro do carro ao lado do cabo Tactrix, eliminando a necessidade de levar um PC de mesa para a garagem ou puxar cabos USB longos.
- **Papel exato no processo:**
  - Conecta-se diretamente ao Tactrix via **USB Host (OTG)** sem precisar de *root*;
  - Faz a ponte sem fio pelo Wi-Fi local com latência ultrabaixa (`~3–8 ms`);
  - Age como **escudo físico na borda**: confere o `CRC32` de cada bloco antes de enviar para o carro e mantém a ECU acordada (`TesterPresent 0x3E 0x80`) caso o Wi-Fi oscile por alguns segundos.
- **Cuidado essencial:** usar um cabo USB-OTG firme (sem mau contato) e desativar a otimização de bateria do app ("Sem Sleep") para o Android não suspender o Wi-Fi se a tela apagar.

### 5. 🔋 Carregador / Fonte Automotiva Estabilizada
- **O que é (para leigos):** o "nobreak" do carro durante a reprogramação.
- **Papel exato no processo:** quando a chave fica ligada (`Ignição ON`) com o motor desligado, módulos, bombas e luzes consomem energia. Se a bateria cair abaixo de `~11,8 V` no meio da gravação, a memória Flash da ECU pode falhar e travar o módulo.
- **Meta de segurança:** manter `VBATT ≥ 12,50 V` (ideal `13,4–13,8 V` em modo fonte estabilizada, sem picos de partida rápida). **Obrigatório para `Write`.**

### 6. 📶 Rede Wi-Fi Privada Local (ou Hotspot)
- **O que é (para leigos):** a "estrada sem fio" entre o celular dentro do carro e o PC.
- **Papel exato no processo:** transporta os comandos J2534 encapsulados em **ROTP v1.1** na rede local (`porta 9254`).
- **Exigência do Semáforo `GREEN`:** `0%` de perda de pacotes em 100 pings consecutivos, `RTT p95 ≤ 15 ms` e `jitter ≤ 5 ms`.

---

## 2️⃣ Softwares & Camadas Digitais

```mermaid
flowchart TB
    L1["1. 🤖 Agente de IA + Skill (ecu-safe-read-write)<br/>Lê regras, audita tudo, exige Semáforo GREEN e pede confirmação humana"]
    L2["2. 🎛️ Controlador Win32 (server/pcmflash_controller.py)<br/>Audita arquivo 2,0 MB / 62 checksums / SHA-256 e controla PCMflash sem cliques cegos"]
    L3["3. 💾 PCMflash (Módulo 19)<br/>Executa protocolo oficial de leitura/escrita, Seed/Key e Verify&Fix CRC"]
    L4["4. 🧩 Driver Virtual J2534 (ROTPPhoneJ2534.dll)<br/>Traduz chamadas C 32-bit do PCMflash em RPC local (127.0.0.1:9254)"]
    L5["5. 🛰️ ROTP Hub v1.1 (server/tunnel_hub.py)<br/>Aplica trava READ_ONLY, valida token LAN, faz Pre-Flight e Grace Window 12s"]
    L6["6. 📲 App Android ROTP Cockpit (android-edge/)<br/>Conversa via USB-OTG com o Tactrix, valida CRC32, zera RAM e envia Keep-Alive 0x3E"]

    L1 --> L2 --> L3 --> L4 --> L5 --> L6
```

| Camada | Arquivo / Software | Onde Roda | Papel Explicado de Forma Simples |
|---|---|---|---|
| **1. Agente de IA + Skill** | `.agents/skills/ecu-safe-read-write/SKILL.md` | PC | O **supervisor metódico**: não deixa pular backup, confere os 4 Gates e só avança quando você confirma explicitamente |
| **2. Controlador Determinístico** | `server/pcmflash_controller.py` | PC (Python + Win32) | O **operador de precisão**: verifica tamanho `2,0 MB`, `62/62` checksums, `SW/Cal`, `SHA-256`, marca `Verify&Fix CRC` e lê o log real da janela do PCMflash |
| **3. PCMflash** | Software externo (Módulo `[19]`) | PC (Windows 32-bit) | O **gravador automotivo**: conhece a autenticação de segurança (*Seed/Key*) da ECU, gerencia o apagamento de setor e a gravação validada |
| **4. Driver Virtual SAE J2534** | `drivers/rotp_j2534_dll/` (`ROTPPhoneJ2534.dll`) | PC (Windows 32-bit) | O **"cabo USB virtual"**: registrado no Windows como uma interface Tactrix normal; converte `PassThruOpen/Read/Write` para chamadas locais ao Hub |
| **5. ROTP Hub v1.1** | `server/tunnel_hub.py` | PC (Python / FastAPI) | A **central de segurança de rede**: nasce travada em `READ_ONLY`, bloqueia acessos remotos em `/j2534`, aceita `ROTP_AUTH_TOKEN` e absorve microquedas de Wi-Fi por até `12 s` |
| **6. App Android `ROTP Cockpit`** | `android-edge/` (Java nativo) | Smartphone Android | O **escudo dentro do carro**: mantém a porta USB-OTG e o Wi-Fi acordados mesmo com tela apagada, bloqueia pacotes com `CRC32` corrompido e envia `TesterPresent` se a rede travar |
| **7. Monitor Pós-Gravação** | `RoadTestLogger.java` *(embutido no app)* | Smartphone Android | O **vigia após gravar**: funciona offline via USB-OTG para acompanhar DTCs, temperatura, bateria e estabilidade após a primeira partida |

---

## ❓ Dúvida Comum: "Posso fazer tudo direto no PC com cabo USB, sem o celular?"

**Sim!** Se o seu notebook chegar até o carro com segurança:
- Você conecta o **Tactrix OpenPort 2.0** direto na porta USB do notebook (usando o driver J2534 oficial da Tactrix);
- O **Agente de IA**, a **Skill**, a **Auditoria Forense de Binário (`2,0 MB` / `62/62` checksums / `SHA-256`)** e o **Controlador Determinístico do PCMflash** continuam funcionando da mesma forma!
- O **Túnel ROTP via Android** entra quando você quer manter o PC/estação longe da garagem ou acompanhar todo o progresso pelo celular sentado dentro do carro.
