# Licenças — NEXUS VPN

O código do NEXUS VPN é próprio deste projeto. Ele **não** copia código, marca ou
interface do Radmin VPN nem de outros produtos. Abaixo estão os componentes de
terceiros distribuídos junto com os binários e as licenças deles.

## Componentes incluídos nos binários

| Componente | Uso | Licença |
|---|---|---|
| wireguard-go (`golang.zx2c4.com/wireguard`) | Implementação do protocolo WireGuard (cliente) | MIT |
| wireguard-windows (`golang.zx2c4.com/wireguard/windows`), só o pacote `winipcfg` | Configuração de IP, rotas e DNS do adaptador | MIT |
| **Wintun** (`wintun.dll` 0.14.1, assinado pela WireGuard LLC) | Driver do adaptador virtual no Windows | Licença de binários pré-compilados da WireGuard LLC: permite redistribuir o DLL sem modificação junto com o software que o usa |
| gVisor netstack (dependência do wireguard-go, só em testes e no app Android) | Pilha TCP/IP em espaço de usuário | Apache-2.0 |
| Go (biblioteca padrão), `golang.org/x/crypto`, `x/net`, `x/sys`, `x/term`, `x/time` | Criptografia (NaCl box, Argon2id, Ed25519), rede, chamadas de sistema | BSD-3-Clause |
| `github.com/Microsoft/go-winio` | Named pipe com ACL no Windows | MIT |
| `modernc.org/sqlite` | Banco SQLite sem CGO (modo de desenvolvimento) | BSD-3-Clause |
| `github.com/jackc/pgx/v5` | Driver PostgreSQL | MIT |
| `github.com/google/btree`, `github.com/google/uuid` | Estruturas auxiliares | Apache-2.0 / BSD-3-Clause |
| Tauri 2 e plugins (single-instance, notification, autostart) | Janela e bandeja da interface do Windows | MIT ou Apache-2.0 (à escolha) |
| WebView2 (Microsoft Edge) | Motor da interface; já vem com o Windows 10/11 | Licença Microsoft (componente do sistema) |
| NSIS | Gerador do instalador do Windows | zlib/libpng |

"WireGuard" é marca registrada de Jason A. Donenfeld. O NEXUS VPN usa o protocolo
WireGuard, mas não é um produto oficial do WireGuard.

## Texto da licença MIT (wireguard-go, wireguard-windows, go-winio, pgx, Tauri)

> Permission is hereby granted, free of charge, to any person obtaining a copy of
> this software and associated documentation files (the "Software"), to deal in the
> Software without restriction, including without limitation the rights to use,
> copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the
> Software, and to permit persons to whom the Software is furnished to do so,
> subject to the following conditions: The above copyright notice and this
> permission notice shall be included in all copies or substantial portions of the
> Software. THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND.

Os avisos de copyright de cada módulo Go acompanham o código-fonte no cache de
módulos (`go mod download`) e podem ser listados com `go-licenses report ./...`.
