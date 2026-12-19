# KeyFlow — Gerenciador de Keys

Website full-stack para gerar, validar, listar e revogar chaves de acesso.

## Requisitos
- Node.js 18 ou superior
- npm

## Instalação
1. Extraia o ZIP e abra a pasta no terminal.
2. Execute `npm install`.
3. Copie `.env.example` para `.env`.
4. Edite `.env` e defina `ADMIN_TOKEN` com uma sequência aleatória e secreta de pelo menos 24 caracteres.
5. Execute `npm start`.
6. Abra `http://localhost:3000`.

## Recursos
- Geração de 1 a 50 keys por vez.
- Validade de 1, 7, 30, 90 ou 365 dias.
- Verificação pública de key.
- Painel administrativo protegido por token.
- Listagem e revogação de keys.
- SQLite persiste os registros em `data/keys.sqlite`.
- O banco armazena SHA-256 das keys, não a key completa.

## Observações importantes de segurança
- A geração é feita no servidor com `crypto.randomBytes`.
- Nunca publique o arquivo `.env` nem compartilhe o `ADMIN_TOKEN`.
- Use HTTPS e configure backups protegidos antes de publicar na internet.
- Para produção, adicione autenticação individual, logs de auditoria, política de backup e monitoramento.
- O painel inicial pede o token no navegador; para um produto público, substitua isso por login com sessão segura e proteção CSRF.
- O endpoint de verificação informa validade; se for liberar um recurso real, faça a validação no servidor do próprio recurso, não confie em uma checagem feita apenas no navegador.

## Vínculo com dispositivo/navegador
Na primeira validação, a key fica vinculada ao identificador aleatório criado e guardado no armazenamento local daquele navegador. Uma tentativa posterior com a mesma key em outro navegador/perfil será recusada. O painel administrativo mostra se a key já foi vinculada.

**Limitação importante:** sites não têm acesso confiável a um identificador único de hardware. Limpar os dados do navegador, trocar de perfil ou reinstalar pode gerar outro identificador. Por isso, este método vincula a key a uma instalação do navegador, não prova a identidade física do aparelho. Para liberar um produto sensível, implemente autenticação e um fluxo administrativo de redefinição de vínculo.
