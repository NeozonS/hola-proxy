# hola-proxy

Standalone Hola proxy client. Запускается локально и поднимает HTTP-прокси-сервер, который туннелирует трафик через выбранную страну Hola. По умолчанию слушает `127.0.0.1:8080`.

Это форк [Snawoot/hola-proxy](https://github.com/Snawoot/hola-proxy) с переработанной структурой и обновлёнными зависимостями. Ключевые отличия от оригинала:

- HTTP-клиент на [`enetx/surf`](https://github.com/enetx/surf) с Chrome v150 JA3 fingerprint, Windows UA и заголовками как у расширения Hola
- TLS-туннель к Hola-агентам с актуальным Chrome ClientHello (`utls.HelloChrome_Auto`) вместо устаревшего `HelloAndroid_11_OkHttp`
- Стандартная Go-структура (`cmd/` + `internal/`), без глобальных мутабельных переменных
- Hola API инкапсулирован в `hola.Client{}` struct с явной конфигурацией
- Встроенный egress через Opera VPN (`-opera`, код портирован из [`Snawoot/opera-proxy`](https://github.com/Snawoot/opera-proxy), MIT) для стран с гео-блоком Hola

Поддерживается два типа upstream'а: датацентровые прокси (`-proxy-type direct`, по умолчанию) и residental IP пиров в выбраной стране (`-proxy-type lum`). Этот клиент не делает твою машину частью сети Hola — никакие чужие пользователи через тебя не ходят.

---

## Сборка

Требуется Go 1.26+.

### Из исходников

```bash
make native
# бинарь будет в bin/hola-proxy
```

Или через `go install`:

```bash
go install github.com/NeozonS/hola-proxy/cmd/hola-proxy@latest
```

### Под все платформы

```bash
make all       # linux/darwin/windows/freebsd/netbsd/openbsd
make allplus   # + android (требует NDK)
```

### Полезные таргеты

```bash
make fmt   # gofmt
make vet   # go vet
make test  # go test
make tidy  # go mod tidy
make clean # rm -f bin/*
```

---

## Использование

Список доступных стран:

```
$ ./bin/hola-proxy -list-countries
ar - Argentina
at - Austria
au - Australia
be - Belgium
bg - Bulgaria
br - Brazil
ca - Canada
ch - Switzerland
cl - Chile
co - Colombia
cz - Czech Republic
de - Germany
dk - Denmark
es - Spain
fi - Finland
fr - France
gb - United Kingdom (Great Britain)
gr - Greece
hk - Hong Kong
hr - Croatia
hu - Hungary
id - Indonesia
ie - Ireland
il - Israel
in - India
is - Iceland
it - Italy
jp - Japan
kr - Korea, Republic of
mx - Mexico
nl - Netherlands
no - Norway
nz - New Zealand
pl - Poland
pt - Portugal
ro - Romania
ru - Russian Federation
se - Sweden
sg - Singapore
sk - Slovakia
tr - Turkey
uk - United Kingdom
us - United States of America
```

Запустить прокси через выбранную страну:

```
$ ./bin/hola-proxy -country de
```

Через residential IP:

```
$ ./bin/hola-proxy -proxy-type lum -country de
```

Residential-прокси доступны не во всех странах каталога. Посмотреть, где они есть:

```
$ ./bin/hola-proxy -list-countries -proxy-type lum
Countries with residential (lum) proxies:
au - Australia
br - Brazil
ca - Canada
...
```

Если указать несуществующую страну, программа напечатает полный список доступных; если для `-proxy-type lum` в стране нет residential-пула — список стран, где residential доступен. Оба списка можно посмотреть и вручную: `-list-countries` (обычный) и `-list-countries -proxy-type lum` (residential).

### Обход гео-блока Hola (RU/BY и др.)

Hola блокирует запросы из некоторых стран-источников на уровне своей инфраструктуры — API (`client.hola.org`) и агенты отвечают `403 Forbidden` / `403 Forbidden source country`, и прокси не может запуститься. Флаг `-opera` включает встроенный egress через сеть Opera VPN (SurfEasy): весь трафик hola-proxy — запросы к API, fallback-агенты и туннели — идёт через общий IP Opera, и Hola воспринимает клиента как обычного пользователя Chrome за Opera VPN. Это происходит внутри одного процесса, без локальных прокси-портов и без изменения настроек клиента: браузер по-прежнему указывает на `127.0.0.1:8080`.

```
$ ./bin/hola-proxy -opera -country us
```

#### Как это работает

Встроенный клиент — минимальный порт [`Snawoot/opera-proxy`](https://github.com/Snawoot/opera-proxy) (MIT). Это не отдельный локальный прокси-порт, а подмена базового dialer'а всего процесса: при `-opera` интерфейс `core.ContextDialer` реализует `opera.Egress`, и каждое соединение hola-proxy — к `client.hola.org`, к fallback-агентам, к zagent-туннелям — уходит через сеть SurfEasy.

Bootstrap повторяет то, что делает браузер Opera при включении VPN:

1. **Анонимная регистрация** — эмулируется анонимный аккаунт SurfEasy через публичные креды API, зашитые в клиент Opera (digest-аутентификация)
2. **Регистрация устройства** — SurfEasy выдаёт логин/пароль для proxy-авторизации на своих узлах
3. **Discovery** — запрашивается список узлов `*.sec-tunnel.com` для выбранной гео-локации (`-opera-country`)
4. **Выбор сервера** — по политике `-opera-selection`: `first` (первый из списка), `random` (случайный) или `fastest` (замер времени загрузки тестового URL через каждый узел, по умолчанию)

Каждый шаг обёрнут в общую retry-политику (`-init-retries` / `-init-retry-interval`), как и остальной bootstrap hola-proxy.

Дальше трафик течёт так: `Egress.DialContext` дозванивается TLS CONNECT до выбранного SurfEasy-узла с proxy-авторизацией текущими кредами устройства, а уже сквозь него — к цели. Hola видит общий exit-IP сети Opera, а не твой.

Нюансы:

- Креды устройства живут несколько часов, поэтому фоновая горутина каждые `-opera-refresh` (4ч по умолчанию) обновляет логин и пароль устройства; после неудачи повторяется каждые `-opera-refresh-retry` (5с). Каждое новое соединение читает актуальные креды, так что обновление подхватывается без перезапуска процесса
- API SurfEasy принимает соединения без SNI и с self-signed сертификатом (так устроен их транспорт), поэтому проверка сертификата делается на соединении к прокси-узлу, а не к API
- Если задан и `-proxy`, он остаётся первым прыжком: и API SurfEasy, и соединения к его узлам дозваниваются сквозь него — работает и комбинация `-proxy -opera`
- `-opera-country` влияет только на выбор ближайшего Opera-сервера; страна выхода для сайтов определяется `-country`

Дополнительные флаги:

- `-opera-country` — локация egress Opera (по умолчанию `EU`; также `AMERICA`, `ASIA`)
- `-opera-selection` — выбор Opera-сервера: `first` / `random` / `fastest` (по умолчанию)
- `-opera-refresh` / `-opera-refresh-retry` — период обновления логина SurfEasy (по умолчанию 4ч / 5с)

Получить список агентов и креды без запуска самого прокси:

```
$ ./bin/hola-proxy -country de -list-proxies -limit 3
Login: user-uuid-a6cf86bec8e342499c9568cc66777735-is_prem-0
Password: 8a30680e98fa
Proxy-Authorization: basic dXNlci11dWlkLWE2Y2Y4N...

host,ip_address,direct,peer,hola,trial,trial_peer,vendor
zagent2799.hola.org,207.154.250.218,22222,22223,22224,22225,22226,digitalocean
zagent2798.hola.org,207.154.248.186,22222,22223,22224,22225,22226,digitalocean
zagent2803.hola.org,157.230.111.167,22222,22223,22224,22225,22226,digitalocean
```

После запуска прокси проверь работу:

```bash
curl -x http://127.0.0.1:8080 https://ifconfig.me
```

---

## Список флагов

| Флаг | Тип | Описание |
| --- | --- | --- |
| `-bind-address` | string | адрес HTTP-прокси (по умолчанию `127.0.0.1:8080`) |
| `-country` | string | код страны (по умолчанию `us`) |
| `-proxy-type` | string | `direct` (датацентр) или `lum` (residential) |
| `-list-countries` | bool | вывести список стран и выйти |
| `-list-proxies` | bool | вывести список агентов и креды |
| `-limit` | uint | количество агентов в `-list-proxies` (по умолчанию 3) |
| `-rotate` | duration | период ротации user UUID (по умолчанию 48h) |
| `-timeout` | duration | таймаут сетевых операций (по умолчанию 35s) |
| `-resolver` | string | DoH/DoT-резолвер (по умолчанию Cloudflare DoH) |
| `-cafile` | string | путь к кастомному CA bundle |
| `-proxy` | string | базовый прокси для всех соединений: `<http\|https\|socks5\|socks5h>://[login:password@]host[:port]` |
| `-opera` | bool | весь трафик через встроенный Opera VPN (SurfEasy) egress — обход гео-блока Hola (см. «Обход гео-блока» выше) |
| `-opera-country` | string | гео-локация Opera egress: `EU`, `AMERICA`, `ASIA` или код страны (по умолчанию `EU`) |
| `-opera-selection` | string | выбор Opera-сервера: `first` / `random` / `fastest` (по умолчанию) |
| `-opera-refresh` | duration | период обновления логина SurfEasy (по умолчанию 4h) |
| `-opera-refresh-retry` | duration | повтор после неудачного обновления логина SurfEasy (по умолчанию 5s) |
| `-user-agent` | string | переопределить User-Agent (по умолчанию — Windows Chrome, совпадающий с TLS-impersonate) |
| `-ext-ver` | string | версия расширения Hola (по умолчанию определяется автоматически) |
| `-hide-SNI` | bool | скрывать SNI в TLS к Hola-агентам (по умолчанию `true`) |
| `-backoff-initial` | duration | стартовая задержка backoff'а для `zgettunnels` |
| `-backoff-deadline` | duration | общий дедлайн всех попыток `zgettunnels` |
| `-init-retries` | int | количество попыток инициализации (`0` = без ограничений) |
| `-init-retry-interval` | duration | задержка между попытками инициализации |
| `-verbosity` | int | уровень логов: 10 debug / 20 info / 30 warn / 40 error / 50 critical |
| `-version` | bool | вывести версию и выйти |

---


## Лицензия

См. [LICENSE](./LICENSE).
