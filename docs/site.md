# Plano do site público — codinome `oni`

> Versão 0.1 — 2026-12-24  
> **Suposição:** "site" = site público do projeto (landing page, download, docs, segurança). Se a intenção era outra (ex.: estrutura da UI do navegador), este documento deve ser ajustado.

## 1. Objetivo

- Apresentar o navegador, distribuir builds assinados e documentar uso e segurança.
- Site estático, leve, sem trackers/cookies, funcional com JavaScript desligado.
- Acessível via Tor e espelhado em um **onion service v3** (mesma build).
- **Código fechado:** publicar só o necessário — manuais, changelog, hashes, assinaturas, licenças, políticas.
- **Zero coleta:** sem analytics, sem CDNs/fontes externas, sem CAPTCHA de terceiros.

## 2. Stack e hospedagem (proposto)

- **Gerador estático:** Astro com output estático e zero JS por padrão (alternativa: Eleventy ou HTML/CSS puro + script de build).
- **Build em CI** a partir de repositório privado do site; deploy em host estático (GitHub Pages / Cloudflare Pages / storage próprio).
- **Espelho `.onion`:** mesma build servida por onion service v3, com aviso de espelho oficial e fingerprints publicados.
- **Cabeçalhos de segurança:** HTTPS obrigatório, HSTS, CSP restritiva (`default-src 'self'`), `Referrer-Policy: no-referrer`, `X-Content-Type-Options: nosniff`, sem cookies.
- **`/.well-known/security.txt`** com contato e chave para reporte de vulnerabilidades.
- **Fontes e ícones self-hosted**; nenhuma requisição de terceiros.
- **Orçamento de performance do site:** HTML+CSS inicial ≤ 150 KB (gzip); zero JS de terceiros; acessibilidade WCAG AA; responsivo.
- **Idioma:** pt-BR na v1, estrutura pronta para EN.

## 3. Arquitetura de informação

| Rota | Página | Conteúdo |
|---|---|---|
| `/` | Landing | Proposta de valor, download principal por SO, blocos de features (Tor e `.onion`; privacidade/anti-tracking; análise embutida; leveza), screenshot do app, CTA para docs |
| `/download` | Download | Versões por SO, requisitos, SHA-256, manifesto e assinatura, passo a passo de verificação, links clearnet e `.onion`, link do changelog |
| `/docs` | Documentação | Índice da documentação do usuário |
| `/docs/primeiros-passos` | Docs | Instalação, verificação de assinatura, primeiro `.onion` |
| `/docs/extensoes` | Docs | WebExtensions do Firefox: instalar `.xpi`, permissões, compatibilidade |
| `/docs/auditoria` | Docs | Botão de auditoria manual em sites normais; auditoria automática em `.onion`; o que é capturado; caps |
| `/docs/relatorios` | Docs | `Normal` × `CRITICO`: rótulos (`Site X-----.onion Normal` / `Site X-----.onion CRITICO`), exemplos, filtros, exportação |
| `/docs/vault` | Docs | Senha, criptografia, backup/restauração, wipe, retenção |
| `/docs/atualizacoes` | Docs | Canais de atualização e verificação de assinatura |
| `/docs/faq` | Docs | Perguntas frequentes |
| `/security` | Segurança | Modelo de ameaça resumido, como reportar vulnerabilidade, chave PGP/minisign, política de divulgação, verificação de builds |
| `/privacy` | Privacidade | Site sem cookies/analytics; dados do app ficam locais; o que sai pelo Tor |
| `/licenca` | Licença | EULA proprietária; componentes de terceiros (Gecko MPL-2.0; Arti MIT/Apache-2.0); marcas |
| `/changelog` | Changelog | Releases com data, hash, link de assinatura e notas |
| `/sobre` | Sobre (opcional) | Projeto e contato |
| `/404` | Erro | Página simples com links para início/download |

### Navegação principal

`Início · Download · Docs · Segurança · Changelog · Licença`  
Rodapé: privacidade, licença, avisos de terceiros, fingerprint da chave, contato de segurança.

## 4. Estrutura de arquivos do repositório do site

```text
site/
  astro.config.mjs
  package.json
  src/
    layouts/
      Base.astro
    components/
      Header.astro
      Footer.astro
      DownloadCard.astro
      FeatureGrid.astro
      SeverityBadge.astro      # Normal / CRITICO
      Callout.astro
      CodeBlock.astro
    pages/
      index.astro
      download.astro
      changelog.astro
      security.astro
      privacy.astro
      licenca.astro
      sobre.astro
      404.astro
      docs/
        index.astro
        [...slug].astro
    content/
      docs/                    # markdown dos guias
      changelog/               # releases em markdown
    styles/
      global.css
  public/
    fonts/                     # self-hosted
    img/                       # screenshots e mockups
    favicon.svg
    robots.txt
    .well-known/security.txt
```

- Binários **não** ficam no repositório: releases ficam em armazenamento versionado do produto (`/downloads/vX.Y.Z/...`) e são assinados no CI.
- O manifesto de release (`manifest.json`) é gerado pelo CI do navegador com: versão, SO, URL, SHA-256, assinatura.

## 5. Fluxo de release e download

1. CI do navegador gera binários para cada SO.
2. Assina os artefatos (Ed25519/minisign) e gera `SHA256SUMS` + manifesto assinado.
3. Publica em caminho versionado e imutável `/downloads/vX.Y.Z/...`.
4. Site lê o manifesto no build/deploy e renderiza a página de download.
5. Mirror `.onion` é atualizado pelo mesmo pipeline.
6. Página `/download` ensina a verificar com `minisign`/`sha256sum` (comandos para cada SO).

## 6. Como a feature de análise aparece no site

- Página `/docs/relatorios` e um bloco na landing com mockup sanitizado do vault:
  - `Site X-----.onion Normal` (badge neutro)
  - `Site X-----.onion CRITICO` (badge vermelho e destaque no topo)
- Explicação dos gatilhos de `CRITICO` (token de sessão, painel admin, dados de outros usuários, segredos) conforme `docs/requisitos.md` §3.
- Mensagem explícita: **os achados ficam no vault local cifrado; nada é enviado ao site nem a terceiros.**

## 7. Fases de entrega do site

1. **v0:** landing + download + verificação + privacidade + página mínima de licença + `security.txt` + espelho `.onion`.
2. **v1:** docs completos (auditoria/relatórios/vault/extensões), changelog, FAQ, screenshots.
3. **v2:** versão em inglês, notas de release, mais mockups/estudos de caso.

## 8. Decisões pendentes do site

- Nome, marca e domínio do produto.
- Modelo de distribuição: grátis, pago ou com ativação.
- Hospedagem (e se o espelho `.onion` entra já na v0).
- Idiomas na v1 (pt-BR apenas ou pt-BR + EN).
- Nível de detalhe público sobre as regras de dados sensíveis.
