# NEXUS VPN — Projeto de Rede

## 1. Endereçamento

* Cada rede tem uma sub-rede IPv4 privada própria (padrão: próxima `/24` livre em
  `10.10.0.0/16` … `10.250.0.0/16` dentro de `10.0.0.0/8`; personalizável).
* Sub-redes aceitas: RFC 1918 (`10/8`, `172.16/12`, `192.168/16`) e CGNAT
  `100.64/10`, prefixo entre `/16` e `/28`. Sobreposição entre redes do mesmo
  dispositivo é recusada no ingresso.
* `.0` rede, `.1` reservado para o **DNS interno virtual** do cliente, último endereço
  é broadcast. Alocação: menor endereço livre a partir de `.2`; a reserva é feita
  em transação com restrição `UNIQUE(network_id, ip)` — sem conflito mesmo com
  ingressos concorrentes. O IP é estável enquanto o dispositivo pertencer à rede e
  pode ser fixado manualmente pelo administrador (`PATCH /v1/networks/{id}/members/{dev}`).
* Um dispositivo pode participar de várias redes ao mesmo tempo: a interface
  recebe um IP por rede.

## 2. Roteamento e túnel

* Uma interface WireGuard por dispositivo (`NEXUS` no Windows, `nexus0` no Linux,
  `VpnService` no Android).
* *AllowedIPs* de cada peer = IPs `/32` do peer **nas redes compartilhadas**.
* Rotas instaladas: a sub-rede de cada rede (split tunnel). Full tunnel **não** é
  implementado nesta versão — a opção aparece desabilitada na interface.
* MTU padrão **1280** (configurável 1200–1420). Cálculo: 1280 + 80 (IPv6 + UDP +
  WireGuard) + 37 (cabeçalho Relay) = 1397 < 1500.

## 3. Isolamento entre redes

Mesmo quando um dispositivo pertence a duas redes, o filtro do núcleo
(`clients/core/filter.go`) só entrega ao sistema um pacote vindo do peer P se
**origem e destino pertencem à mesma rede** que P compartilha com este
dispositivo. Pacotes de saída para IPs fora das redes conhecidas são descartados.
A rede de um peer revogado some do netmap → o peer é removido do WireGuard →
handshakes passam a falhar.

## 4. Descoberta de endpoints e NAT traversal

### 4.1 STUN
O cliente envia *Binding Request* (RFC 5389) a partir do **mesmo socket UDP** usado
pelo WireGuard para o STUN de cada relay (porta padrão 3478) e lê o
`XOR-MAPPED-ADDRESS`. Endpoints publicados no servidor:
`stun:<ip:porta refletido>`, `local:<ip:porta da LAN>`.

### 4.2 Disco (sinalização no plano de dados)
Mensagens UDP no mesmo socket:

```
NXD1 | chave pública disco do remetente (32) | nonce (24) | box(X25519+XSalsa20-Poly1305)
payload: tipo (1: PING, 2: PONG) | txid (12) | [PONG: IP visto (16) | porta (2)]
```

Ambos os lados enviam PING para todos os candidatos do outro ao mesmo tempo
(*UDP hole punching*); cada PONG confirma um caminho e mede o RTT. Somente
endereços validados por disco são aceitos como origem de pacotes WireGuard diretos.

### 4.3 Sinalização via servidor
`GET /v1/netmap?since=N` (long-poll ≤ 25 s). Quando um peer publica endpoints
novos, muda de estado ou é revogado, o servidor incrementa a versão e acorda
os long-polls dos dispositivos afetados. Assim os dois lados iniciam as sondagens
quase simultaneamente.

### 4.4 Limitações reais
NAT simétrico (inclusive muitos CGNAT de operadoras móveis), firewalls corporativos
e bloqueio de UDP podem impedir o caminho direto. Nesses casos o Relay é usado.
Se UDP estiver totalmente bloqueado, nem o Relay UDP funciona (transporte TCP/443
para o Relay está fora do escopo desta versão).

## 5. Relay

Formato UDP (todas as mensagens começam com `NXR1` + tipo):

| Tipo | Direção | Corpo |
|---|---|---|
| `0x01 AUTH` | cliente→relay | cookie (32) · token de dispositivo |
| `0x02 CHALLENGE` | relay→cliente | cookie (32) = HMAC(segredo local, ip:porta, janela de 2 min) |
| `0x03 AUTH_OK` | relay→cliente | — |
| `0x04 PAIR` | cliente→relay | token de par (origem→destino) |
| `0x05 PAIR_OK` | relay→cliente | chave destino (32) |
| `0x06 SEND` | cliente→relay | chave destino (32) · pacote WireGuard |
| `0x07 RECV` | relay→cliente | chave origem (32) · pacote WireGuard |
| `0x08 PING` / `0x09 PONG` | ambos | txid (8) — keepalive e RTT |
| `0x0A ERROR` | relay→cliente | código (1) |

* **Token de dispositivo**: `v1 | chave WG (32) | expira (8) | HMAC-SHA256`.
* **Token de par**: `v1 | origem (32) | destino (32) | expira (8) | HMAC-SHA256`.
  Emitidos pelo servidor (segredo compartilhado com os relays), válidos 30 min.
* O cookie (*return-routability*) impede registrar endereços forjados; respostas do
  relay nunca são maiores que a requisição (sem amplificação).
* Limites: banda por cliente (token bucket, padrão 20 Mbit/s), clientes máximos,
  pares por cliente, sessões expiram após 90 s sem tráfego.
* O relay nunca vê o conteúdo: só encaminha pacotes WireGuard já cifrados.
* Seleção: o netmap lista os relays com região; o cliente mede RTT (PING/PONG) a
  todos e usa o de menor latência saudável; o peer remoto usa o *seu* relay
  preferido e cada lado envia ao relay em que o **destino** está registrado
  (informado no netmap como `home_relay`).

## 6. Máquina de estados do caminho (por peer)

```
            pong                       sem pong por 12 s
 PROBING ─────────► DIRECT ───────────────────────────► RELAY
    │  ▲               ▲                                  │
    │  │ endpoints/rede│              pong (sondagem 10 s)│
    │  └── mudaram ────┴──────────────────────────────────┘
    │ 4 s sem pong
    └──────────────────────────────────────────────────► RELAY
```

* **PROBING**: pings a cada 1 s para todos os candidatos; dados vão pelo Relay
  (se houver) para não perder pacotes.
* **DIRECT**: dados para o endereço confirmado de menor RTT; heartbeat a cada 5 s.
* **RELAY**: dados pelo relay do destino; sondagem direta a cada 10 s.
* Sem relay disponível e sem caminho direto: pacotes vão para todos os candidatos.

Implementação: `clients/core/pathfsm.go` (função pura com testes por transição).

## 7. DNS interno

* Nomes: `<dispositivo>.<rede>.nexus` e `<dispositivo>.nexus` (rede primária).
* O cliente responde DNS em `<rede>.1:53` dentro do próprio túnel (sem tocar a LAN).
* Windows: servidor DNS da interface + regra NRPT para `.nexus`.
  Android: `addDnsServer`; consultas não `.nexus` são encaminhadas ao DNS da rede
  física (descoberto via `LinkProperties`).

## 8. Broadcast e multicast (jogos LAN)

Desligado por padrão; ativável por rede (`lan_discovery`) com lista de portas UDP.
O cliente replica, como unicast para cada peer da mesma rede, pacotes UDP
destinados a `255.255.255.255`, ao broadcast da sub-rede, ou a multicast
`224.0.0.0/4`, somente nas portas permitidas, limitado a 20 pacotes/s por porta.
Não funciona para jogos que dependem de camada 2 (IPX, quadros Ethernet brutos)
nem de IGMP/roteamento multicast completo.
