# 🛡️ Auditoria e Vistoria de Segurança — Publicação em Repositório Público

Este documento apresenta o **mapeamento completo dos 12 pontos críticos de segurança** que devem ser vistoriados antes de publicar código de leitura/gravação de ECU e um arquivo binário em um repositório público Git, seguido do **resultado verificado** desta auditoria.

---

## 1. Mapeamento dos 12 Pontos de Segurança

```mermaid
flowchart LR
    subgraph PRIV["🔐 Privacidade & Terceiros"]
        P1["1. Caminhos locais / usuário"]
        P2["2. Segredos, chaves e e-mails"]
        P3["3. Referências pessoais e de terceiros"]
        P4["4. Artefatos privados (.keystore/.env/.ori)"]
    end

    subgraph SCOPE["🧩 Escopo & Propriedade Intelectual"]
        S1["5. Zero detalhes de criação de mapas"]
        S2["6. Privacidade do binário (.bin sem VIN)"]
        S3["7. Integridade criptográfica SHA-256 + 62/62 cks"]
        S4["8. Licença + Aviso de responsabilidade"]
    end

    subgraph SEC["🛡️ Segurança de Rede & Hardware"]
        N1["9. Trava READ_ONLY padrão (write_armed=False)"]
        N2["10. Isolamento Loopback em /j2534"]
        N3["11. Autenticação LAN opcional (ROTP_AUTH_TOKEN)"]
        N4["12. Histórico Git limpo + autor neutro"]
    end
```

---

## 2. Resultado da Vistoria Automatizada & Manual

Todos os pontos abaixo foram validados executando `python scripts/security_audit.py` e as suítes automatizadas `tests/test_rotp_v11_resilience.py` e `tests/test_full_remap_workflow.py`.

| # | Ponto de Segurança Mapeado | Risco Evitado | Ação Aplicada / Verificação | Status |
|---:|---|---|---|:---:|
| **01** | **Caminhos locais de sistema (`OS Paths`)** | Exposição de nome de usuário local, pastas pessoais e estrutura de discos | Todos os caminhos fixos foram substituídos por variáveis de ambiente (`PCMFLASH_EXE`, `ANDROID_HOME`, `JAVA_HOME`, `ROTP_STAGE_DIR`, `ROTP_BACKUPS_DIR`) | **✅ PASS** |
| **02** | **Segredos, tokens, chaves e e-mails** | Vazamento de credenciais de nuvem, tokens GitHub, chaves privadas ou e-mails reais | Varredura regex em 100% dos arquivos de texto + `.gitignore` bloqueando `.env`, `*.pem`, `*.key`, `*.keystore` | **✅ PASS** |
| **03** | **Referências pessoais, geográficas e de terceiros** | Identificação do autor, aparelho celular específico, cidade/região ou nomes de terceiros | Removidos todos os nomes de dispositivos específicos, regiões, códigos de sessão pessoais, referências de terceiros e termos de hardware não oficial; pacote Android padronizado para `com.rotp.edge` | **✅ PASS** |
| **04** | **Artefatos compilados e keystores** | Publicação de chaves de assinatura Android (`debug.keystore`), `.apk`, `.dll`, `.exe` ou backups `.ori` | Exclusão total de binários compilados e keystores; scripts `build_dll.ps1` e `build_apk.ps1` geram tudo localmente sob demanda | **✅ PASS** |
| **05** | **Isolamento estrito: ZERO criação de mapas** | Vazamento de engenharia reversa, endereços de tabelas ou receitas de calibração | Removidas todas as descrições de tabelas, endereços hexadecimais de calibração e scripts de construção; mantido apenas o fluxo de **leitura, auditoria e gravação** | **✅ PASS** |
| **06** | **IPs de rede local (`LAN`)** | Exposição da topologia interna de rede privada | Detecção dinâmica de IP local no `tunnel_hub.py`; apenas placeholder genérico `192.168.1.100` nos exemplos e campo editável do app | **✅ PASS** |
| **07** | **Interlock `READ_ONLY` por padrão** | Gravação acidental na ECU ao iniciar o servidor | `write_armed = False` na inicialização e restaurado automaticamente em `finally`; bloqueia UDS `0x10 0x02`, `0x31 FF00`, `0x34`, `0x36` e `0x37` (provado em teste automatizado) | **✅ PASS** |
| **08** | **Isolamento Loopback no endpoint `/j2534`** | Injeção remota de frames CAN/UDS por outros dispositivos na mesma rede Wi-Fi | `POST /` e `POST /j2534` rejeitam com **HTTP `403 Forbidden`** qualquer origem fora de `127.0.0.1` / `::1` | **✅ PASS** |
| **09** | **Autenticação LAN (`ROTP_AUTH_TOKEN`)** | Controle não autorizado do Hub ou WebSocket em redes Wi-Fi compartilhadas | Suporte a token via `ROTP_AUTH_TOKEN` com comparação em tempo constante (`hmac.compare_digest`) em APIs e WebSockets (`/ws/tunnel`, `/ws/status`) | **✅ PASS** |
| **10** | **Auditoria forense da Release `v1.4` (`.bin`)** | Publicação de imagem corrompida, recortada (`1,5 MB`) ou com checksum inválido | Verificado: `2.097.152 bytes` exatos, `62/62` blocos `sum16` íntegros, assinaturas e banco superior preservados, `SHA-256` conferido com `releases/v1.4/SHA256SUMS.txt` | **✅ PASS** |
| **11** | **Privacidade interna da Release `v1.4` (`.bin`)** | Vazamento de número de chassi (`VIN`), chaves de imobilizador ou marcas d'água | Inspeção de strings no binário confirmou **`0` VIN**, **`0` e-mails**, **`0` dados pessoais** e **`0` marcas de terceiros** (VIN e imobilizador ficam na EEPROM/DFLASH separada, não na PFLASH) | **✅ PASS** |
| **12** | **Licença, Disclaimer & Skill válida** | Uso indevido sem ciência de riscos mecânicos/elétricos | `LICENSE` (MIT + Disclaimer automotivo), `.agents/skills/ecu-safe-read-write/SKILL.md` com frontmatter YAML válido e testes ponta a ponta aprovados | **✅ PASS** |

---

## 3. Pontos de Atenção Antes do `git push` Público

> [!WARNING]
> **Antes de publicar em um repositório remoto (GitHub/GitLab), o mantenedor deve conferir manualmente 3 itens fora do código-fonte:**
> 1. **Conta Git / GitHub de destino:** verifique com `gh auth status` se a conta autenticada é a conta pública desejada (e **não** uma conta corporativa ou de terceiros).
> 2. **Autor do Commit (`git log`):** confirme que `user.name` e `user.email` no repositório local usam um identificador neutro/público (ex.: e-mail `noreply` do GitHub), evitando expor e-mails pessoais no histórico Git.
> 3. **Aspecto Legal / Propriedade Intelectual de Binários ECU:** o arquivo em `releases/v1.4/` é uma imagem PFLASH completa de `2,0 MB` (livre de dados pessoais/VIN). Certifique-se de que deseja disponibilizar o binário integral publicamente sob sua responsabilidade educacional/de pesquisa.

---

## 4. Como Reexecutar Esta Vistoria a Qualquer Momento

```powershell
# Auditoria de 12 pontos (segurança, privacidade, escopo e integridade do binário)
python scripts\security_audit.py

# Testes automatizados de segurança (Trava READ_ONLY, CRC32, Grace Window 12s, Auditoria 2MB vs 1.5MB)
python tests\test_rotp_v11_resilience.py

# Simulação ponta a ponta de 8 etapas (ECU virtual + Keep-Alive 0x3E)
python tests\test_full_remap_workflow.py
```
