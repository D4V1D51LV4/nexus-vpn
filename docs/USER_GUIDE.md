# NEXUS VPN — Manual do usuário

O NEXUS VPN coloca seus computadores e celulares numa **rede particular**, como se
estivessem no mesmo escritório, mesmo estando em cidades diferentes. Cada aparelho ganha
um endereço próprio dentro dessa rede, por exemplo `10.10.0.2`.

## 1. Primeiro acesso

1. Instale o aplicativo (peça o instalador ao responsável pela rede).
2. Na tela de entrada, preencha:
   - **Servidor**: o endereço que o responsável passou (ex.: `https://vpn.suaempresa.com.br`);
   - **E-mail** e **Senha** (ou toque em *Criar conta*, se o cadastro estiver aberto);
   - **Nome deste dispositivo**: algo fácil de reconhecer, como `pc-recepcao` ou `celular-joao`.
3. Toque em **Entrar**. No celular, aceite o pedido de VPN do Android.

## 2. Entrar em uma rede

Peça um **código de convite** ao dono da rede. Ele tem este formato:
`NXS-ABCDE-FGHIJ-KLMNO-PQRST`.

- Computador: **Redes → Entrar com convite** → cole o código → **Entrar**.
- Celular: **Redes → Convite** → cole o código → **OK**.

Se a rede exigir aprovação, aparece "aguardando aprovação" até o dono aprovar.

## 3. Conectar e desconectar

O botão grande da tela **Início** liga e desliga. Verde = conectado.

No computador, a VPN continua funcionando com a janela fechada (ícone perto do relógio).
Clique com o botão direito no ícone para conectar, desconectar ou abrir a janela.

## 4. Usar a rede

Na tela **Início** aparece a lista de dispositivos da rede com o endereço de cada um.
Use esse endereço, ou o nome, nos programas de sempre:

| Para… | Use |
|---|---|
| Abrir uma pasta compartilhada | No Explorador: `\10.10.0.10` ou `\servidor.empresa.nexus` |
| Área de Trabalho Remota | `mstsc` → computador `10.10.0.3` |
| Sistema/ERP ou banco de dados | No campo "servidor" do programa: `10.10.0.10` (ex.: SQL Server `10.10.0.10,1433`) |
| Jogo em LAN | "Conectar por IP" com o endereço do anfitrião; se o dono ativou *Descoberta LAN*, alguns jogos encontram a partida sozinhos |

Os nomes seguem o padrão `nome-do-dispositivo.nome-da-rede.nexus` (ou só
`nome-do-dispositivo.nexus`).

> O outro computador precisa **permitir** o acesso no firewall dele, e o programa precisa
> estar ligado. O NEXUS só cria o caminho; ele não abre nada sozinho.

### Tipo de conexão

- **Direta (P2P)**: os aparelhos falam diretamente — o mais rápido.
- **Relay**: quando a rede de algum lado não permite a conexão direta, o tráfego passa
  pelo servidor de apoio, **continua cifrado** e pode ficar um pouco mais lento.

## 5. Convidar alguém (dono ou administrador da rede)

**Redes → Copiar convite** → escolha validade e quantos usos → **Gerar convite**. O código
é copiado e só aparece uma vez. No celular, use **Compartilhar** para mandar pelo WhatsApp
ou e-mail.

## 6. Segurança

- Use uma senha longa e só sua. Ative a **verificação em duas etapas** no painel web
  (endereço do servidor + `/admin/` → Minha conta).
- Perdeu um aparelho? Em outro dispositivo, abra **Dispositivos** e toque em **Revogar** no
  aparelho perdido, ou peça ao administrador.
- **Sair da conta** remove este aparelho da sua conta e de todas as redes.

## 7. Algo não funciona?

Veja o [guia de problemas](TROUBLESHOOTING.md). Para pedir ajuda, use **Diagnóstico →
Copiar relatório** (no celular, Ajustes → Copiar relatório) e envie ao responsável: o
relatório não contém senhas nem chaves.
