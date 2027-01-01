# hola-proxy

Standalone Hola proxy client: starts a local HTTP proxy (`127.0.0.1:8080`) that tunnels traffic through a Hola node in the country of your choice. Fork of Snawoot/hola-proxy.

Локальный HTTP-прокси (`127.0.0.1:8080`), который туннелирует трафик через выбранную страну Hola. Форк Snawoot/hola-proxy.

[English](#english) · [Русский](#русский)

## English

### What it does

- HTTP client and agent tunnels with the TLS fingerprint of current desktop Chrome; API requests carry the Hola extension's headers ([`enetx/surf`](https://codeberg.org/enetx/surf))
- Picks the fastest Hola agent at startup; datacenter (`-proxy-type direct`) or residential (`-proxy-type lum`) exits
- Ban-aware bootstrap: stable UUID, validated `-country`, every fallback mirror tried, automatic switch to another Opera exit on a ban
- Embedded Opera VPN egress (`-opera`) for countries Hola geo-blocks, ported from Snawoot/opera-proxy; Opera's network sees the matching Opera release, so both ends of the chain deal with one coherent browser

Your machine does not become part of the Hola network: no other users' traffic goes through you.

### Build

Go 1.27+.

```bash
make native                                   # bin/hola-proxy
go install github.com/NeozonS/hola-proxy/cmd/hola-proxy@latest
docker build -t hola-proxy . && docker run --rm -p 127.0.0.1:8080:8080 hola-proxy -country de
```

`make all` / `make allplus` build every platform (the latter adds Android, NDK required); `make test`, `make vet`, `make fmt` are available too.

### Usage

```bash
hola-proxy -list-countries                # available countries
hola-proxy -country de                    # run through Germany
hola-proxy -proxy-type lum -country de    # residential exit (not every country has one: -list-countries -proxy-type lum)
hola-proxy -opera -country us             # via the Opera egress, see below
curl -x http://127.0.0.1:8080 https://ifconfig.me   # check the exit IP
```

An unknown `-country` prints the list of valid codes. `hola-proxy -h` lists all flags.

### Bypassing Hola's geo-block with `-opera`

Hola refuses connections from some source countries (`403 Forbidden source country`). `-opera` routes all hola-proxy traffic through the Opera VPN (SurfEasy) network inside the same process, so Hola sees a shared Opera exit IP; the browser still points at `127.0.0.1:8080`. `-proxy` can be combined with it and stays the first hop.

Hola temporarily bans exits with too many new registrations — the Opera exits are shared, so sometimes a whole geo is banned at once. The client handles this itself:

- on a ban it switches to another Opera node and retries; once `-opera-country` (`EU`, the default) is exhausted, it tries `AMERICA` and `ASIA`
- if every node is banned it waits `-ban-cooldown` (1h) and tries again
- **run one instance per IP** — parallel instances and frequent restarts are what trigger the bans

### Troubleshooting

| Log message | Meaning | Fix |
| --- | --- | --- |
| `403 Forbidden source country` | your source country is blocked | `-opera`, or `-proxy` with an upstream in an allowed country |
| `temporary ban detected` … `Switched SurfEasy endpoint` | that Opera exit is banned; the client moves on | let it run; tune the pause with `-ban-cooldown` |
| `country "xx" is not available in Hola` | unknown `-country` | pick a code from the printed list |
| `has no residential (lum) pool` | no residential exits in that country | `-list-countries -proxy-type lum` |
| `Can't listen on ...` | port busy, another instance running | stop it or change `-bind-address` |
| `opera:` errors while `-opera` starts on a filtered network | the network cuts sessions by server name | `-opera-hide-sni` |

On Termux pass `-bootstrap-dns 1.1.1.1:53`; a gost chaining guide is in [docs/gost-termux-guide.md](docs/gost-termux-guide.md) (Russian).

Exit codes: `0` ok, `2` usage, `3`–`5` bootstrap failed (listing, credentials, no agent), `6`–`8` bad `-proxy`/`-resolver`/extension version, `9` unknown country, `14`–`17` log file, CA file, port, Opera init.

### Key flags

| Flag | Description |
| --- | --- |
| `-country` | exit country code (default `us`) |
| `-proxy-type` | `direct` (default) or `lum` (residential) |
| `-bind-address` | listen address (default `127.0.0.1:8080`) |
| `-opera` | route everything through the embedded Opera VPN egress |
| `-opera-country`, `-opera-selection` | Opera geo (`EU`/`AMERICA`/`ASIA`, default `EU`); node choice `first`/`random`/`fastest` (default) |
| `-opera-hide-sni` | hide the server name in TLS sessions with SurfEasy's API and nodes, for networks that filter by it; the API's certificate is then not verified |
| `-proxy` | upstream proxy for all connections: `http\|https\|socks5\|socks5h://[user:pass@]host:port` |
| `-list-countries`, `-list-proxies` | print countries, or agents with credentials, and exit |
| `-ban-cooldown` | pause after a ban, or when every Opera exit is banned (default 1h) |
| `-bootstrap-dns` | DNS server for bootstrap lookups (Termux) |
| `-ext-ver` | Hola extension version; detected automatically when omitted |
| `-log-file`, `-verbosity` | extra log sink; level 10 debug … 50 critical (default 20) |

---

## Русский

### Что это

- HTTP-клиент и туннели до агентов — с TLS-отпечатком актуального desktop-Chrome; запросы к API несут заголовки расширения Hola ([`enetx/surf`](https://codeberg.org/enetx/surf))
- При старте выбирается самый быстрый агент Hola; выходы — датацентровые (`-proxy-type direct`) или residential (`-proxy-type lum`)
- Bootstrap, устойчивый к банам: стабильный UUID, проверка `-country`, обход всех fallback-зеркал, автоматический переход на другой exit Opera при бане
- Встроенный egress через Opera VPN (`-opera`) для стран с гео-блоком Hola, порт Snawoot/opera-proxy; для сети Opera клиент — соответствующий выпуск Opera, обе стороны цепочки видят один связный браузер

Ваша машина не становится частью сети Hola: чужой трафик через вас не ходит.

### Сборка

Go 1.27+.

```bash
make native                                   # bin/hola-proxy
go install github.com/NeozonS/hola-proxy/cmd/hola-proxy@latest
docker build -t hola-proxy . && docker run --rm -p 127.0.0.1:8080:8080 hola-proxy -country de
```

`make all` / `make allplus` собирают все платформы (вторая добавляет Android, нужен NDK); есть также `make test`, `make vet`, `make fmt`.

### Использование

```bash
hola-proxy -list-countries                # доступные страны
hola-proxy -country de                    # через Германию
hola-proxy -proxy-type lum -country de    # residential-выход (есть не во всех странах: -list-countries -proxy-type lum)
hola-proxy -opera -country us             # через egress Opera, см. ниже
curl -x http://127.0.0.1:8080 https://ifconfig.me   # проверить IP выхода
```

При неизвестном `-country` печатается список допустимых кодов. Все флаги: `hola-proxy -h`.

### Обход гео-блока Hola через `-opera`

Hola отказывает в соединении некоторым странам-источникам (`403 Forbidden source country`). Флаг `-opera` ведёт весь трафик hola-proxy через сеть Opera VPN (SurfEasy) внутри того же процесса — Hola видит общий exit-IP Opera, браузер по-прежнему указывает на `127.0.0.1:8080`. Сочетается с `-proxy`, который остаётся первым прыжком.

Hola временно банит exit'ы со слишком большим числом новых регистраций; exit'ы Opera общие, поэтому иногда банится целое гео. Клиент справляется с этим сам:

- при бане переходит на другой узел Opera и повторяет; когда узлы `-opera-country` (`EU` по умолчанию) кончились — пробует `AMERICA` и `ASIA`
- если забанены все — ждёт `-ban-cooldown` (1ч) и пробует снова
- **запускайте один экземпляр на IP** — именно параллельные экземпляры и частые перезапуски провоцируют баны

### Диагностика

| Сообщение в логе | Значение | Что делать |
| --- | --- | --- |
| `403 Forbidden source country` | ваша страна заблокирована | `-opera` или `-proxy` с upstream в разрешённой стране |
| `temporary ban detected` … `Switched SurfEasy endpoint` | этот exit Opera забанен, клиент идёт дальше | дать поработать; пауза — через `-ban-cooldown` |
| `country "xx" is not available in Hola` | неизвестный `-country` | выбрать код из напечатанного списка |
| `has no residential (lum) pool` | в стране нет residential-выходов | `-list-countries -proxy-type lum` |
| `Can't listen on ...` | порт занят, запущен другой экземпляр | остановить его или сменить `-bind-address` |
| ошибки `opera:` при запуске с `-opera` в фильтрующей сети | сеть режет сессии по имени сервера | `-opera-hide-sni` |

На Termux передавайте `-bootstrap-dns 1.1.1.1:53`; гайд по цепочке с gost — в [docs/gost-termux-guide.md](docs/gost-termux-guide.md).

Коды выхода: `0` успех, `2` аргументы, `3`–`5` ошибка запуска (список, креды, нет агента), `6`–`8` неверный `-proxy`/`-resolver`/версия расширения, `9` неизвестная страна, `14`–`17` лог-файл, CA-файл, порт, инициализация Opera.

### Основные флаги

| Флаг | Описание |
| --- | --- |
| `-country` | код страны выхода (по умолчанию `us`) |
| `-proxy-type` | `direct` (по умолчанию) или `lum` (residential) |
| `-bind-address` | адрес прослушивания (по умолчанию `127.0.0.1:8080`) |
| `-opera` | весь трафик через встроенный egress Opera VPN |
| `-opera-country`, `-opera-selection` | гео Opera (`EU`/`AMERICA`/`ASIA`, по умолчанию `EU`); выбор узла `first`/`random`/`fastest` (по умолчанию) |
| `-opera-hide-sni` | скрывать имя сервера в TLS-сессиях с API и узлами SurfEasy — для сетей с фильтрацией по нему; сертификат API при этом не проверяется |
| `-proxy` | базовый прокси для всех соединений: `http\|https\|socks5\|socks5h://[user:pass@]host:port` |
| `-list-countries`, `-list-proxies` | вывести страны либо агентов с кредами и выйти |
| `-ban-cooldown` | пауза после бана или когда забанены все exit'ы Opera (по умолчанию 1ч) |
| `-bootstrap-dns` | DNS-сервер для bootstrap-запросов (Termux) |
| `-ext-ver` | версия расширения Hola; если не задана — определяется сама |
| `-log-file`, `-verbosity` | дополнительный файл логов; уровень 10 debug … 50 critical (по умолчанию 20) |

---

## License / Лицензия

MIT, see [LICENSE](./LICENSE). The Opera client is a port of Snawoot/opera-proxy (MIT, [internal/opera/LICENSE](internal/opera/LICENSE)).
