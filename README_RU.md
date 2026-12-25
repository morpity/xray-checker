# Xray Checker

[![GitHub Release](https://img.shields.io/github/v/release/kutovoys/xray-checker?style=flat&color=blue)](https://github.com/kutovoys/xray-checker/releases/latest)
[![GitHub Actions Workflow Status](https://img.shields.io/github/actions/workflow/status/kutovoys/xray-checker/build-publish.yml)](https://github.com/kutovoys/xray-checker/actions/workflows/build-publish.yml)
[![DockerHub](https://img.shields.io/badge/DockerHub-kutovoys%2Fxray--checker-blue)](https://hub.docker.com/r/kutovoys/xray-checker/)
[![Documentation](https://img.shields.io/badge/docs-xray--checker.kutovoy.dev-blue)](https://xray-checker.kutovoy.dev/)
[![Live Demo](https://img.shields.io/badge/demo-live-brightgreen)](https://demo-xray-checker.kutovoy.dev/)
[![Telegram Chat](https://img.shields.io/badge/Telegram-Chat-blue?logo=telegram)](https://t.me/+uZCGx_FRY0tiOGIy)
[![GitHub License](https://img.shields.io/github/license/kutovoys/xray-checker?color=greeen)](https://github.com/kutovoys/xray-checker/blob/main/LICENSE)
[![ru](https://img.shields.io/badge/lang-ru-blue)](https://github.com/kutovoys/xray-checker/blob/main/README_RU.md)
[![en](https://img.shields.io/badge/lang-en-red)](https://github.com/kutovoys/xray-checker/blob/main/README.md)

Xray Checker - это инструмент для мониторинга доступности прокси-серверов с поддержкой протоколов VLESS, VMess, Trojan и Shadowsocks. Он автоматически тестирует соединения через Xray Core и предоставляет метрики для Prometheus, а также API-эндпоинты для интеграции с системами мониторинга.

<div align="center">
  <img src=".github/screen/xray-checker.webp" alt="Dashboard Screenshot">
</div>

> [!TIP]
> **Попробуйте демо:** Посмотрите Xray Checker в действии на [demo-xray-checker.kutovoy.dev](https://demo-xray-checker.kutovoy.dev/)

## 🚀 Основные возможности

- 🔍 Мониторинг работоспособности Xray-прокси серверов (VLESS, VMess, Trojan, Shadowsocks)
- 🔄 Автоматическое обновление конфигурации из подписки (поддержка нескольких подписок)
- 📊 Экспорт метрик в формате Prometheus с поддержкой Pushgateway
- 🌐 REST API с документацией OpenAPI/Swagger
- 🌓 Веб-интерфейс с темной/светлой темой
- 🎨 Полная кастомизация веб-интерфейса (свой логотип, стили или весь шаблон)
- 📄 Публичная страница статуса для VPN-сервисов (без аутентификации)
- 📥 Эндпоинты для интеграции с системами мониторинга (Uptime Kuma и др.)
- 🔒 Защита метрик и веб-интерфейса с помощью Basic Auth
- 🐳 Поддержка Docker и Docker Compose
- 🌍 Автоматическое управление geo-файлами (geoip.dat, geosite.dat)
- 📝 Гибкая загрузка конфигурации:
  - URL-подписки (base64, JSON)
  - Share-ссылки (vless://, vmess://, trojan://, ss://)
  - JSON-файлы конфигурации
  - Папки с конфигурациями

Полный список возможностей доступен в [документации](https://xray-checker.kutovoy.dev/ru/intro/features).

## 🚀 Быстрый старт

### Точка проверки NPVPN через Docker

Точка проверки загружает узлы из подписки, проверяет их из сети, где запущен контейнер,
и раз в 2 минуты отправляет результаты во внешний мониторинг NPVPN (дашборд «Xray Node Checks»).
Нужен образ [форка NPVPN](https://github.com/npvpn/xray-checker) `npvpn/xray-checker:latest` —
последняя выпущенная версия: в нём значения по умолчанию — рабочие настройки точек NPVPN.

Задать нужно только четыре переменные:

- `SUBSCRIPTION_URL` — адреса подписок с окончанием `/v2ray-json`. Точка проверяет все проды сразу: `<прод>=<адрес>` через запятую, отчёт каждого прода уходит отдельно. Без имени прода подписка относится к проду из `REPORT_URL`.
- `REPORT_URL` — `https://bot.rutest.npvpn.net:3001/xray-probe/npvpn/report`.
- `REPORT_TOKEN` — значение `XRAY_PROBE_REPORT_TOKEN` из `/home/monitoring/.env` на rutest.
  Спросите у администратора мониторинга, в git его не кладите.
- `PROBE_SLUG` — уникальное имя точки латиницей, например `krsk-rostelecom-home`.
  По нему точка отличается от остальных; не меняйте его после запуска, иначе на дашборде
  появится вторая точка.

Регион, город и оператора задавать не нужно: дашборд определяет их по публичному IP точки
(«RU - Sverdlovsk / K-Telecom / AS48642 / 46.36.16.35»). Старые `PROBE_REGION` и `PROBE_CITY`
необязательны, `PROBE_NAME` и `PROBE_OPERATOR` больше не используются.

```bash
cat > probe.env <<'EOF'
SUBSCRIPTION_URL=npvpn=https://<адрес подписки npvpn>/sub/<ключ>/v2ray-json,<второй прод>=https://<адрес его подписки>/sub/<ключ>/v2ray-json
REPORT_URL=https://bot.rutest.npvpn.net:3001/xray-probe/npvpn/report
REPORT_TOKEN=<токен>
PROBE_SLUG=krsk-rostelecom-home
EOF
chmod 600 probe.env

docker run -d \
  --name xray-probe \
  --pull always \
  --restart unless-stopped \
  --env-file probe.env \
  npvpn/xray-checker:latest
```

`probe.env` содержит ключ подписки и токен — держите его только на машине точки.

**Как обновить точку.** Удалите контейнер (`docker rm -f xray-probe`) и выполните ту же команду `docker run`:
`--pull always` скачает последнюю версию, без него Docker взял бы старый `latest`, который уже есть на машине.
`probe.env` не меняйте. Какая версия запущена, видно в первой строке `docker logs xray-probe`.

**Как проверить, что точка заработала.** Через 2–3 минуты:

1. `docker logs xray-probe` — строки `Success` / `Failed` по каждому узлу, без
   `Failed to send report`.
2. На дашборде «Xray Node Checks», панель «Точки проверки», появилась строка с регионом,
   оператором и IP вашей сети.
3. Состояние точки — **«Работает»**: напрямую открылись MAX или Яндекс, а YouTube и Telegram —
   нет. «Не работает» значит, что сеть точки YouTube или Telegram не режет: проверять через
   неё VPN бессмысленно, хосты по ней не считаются. «Нет интернета» — не открылись ни MAX,
   ни Яндекс.

**Что проверяет точка** (зашито в образ, одинаково на всех точках; из `probe.env` не меняется):

- через каждый узел — скачивание Cloudflare и YouTube (не меньше 17 000 байт за 12 секунд,
  раз в 5 минут) и пинг как в клиенте INCY: `https://www.gstatic.com/generate_204` (ответ не позже 8 секунд;
  засчитывается с первой попытки, а если она не прошла — 2 из 3). Telegram — так, как его открывает
  приложение: первое сообщение входа MTProto (`req_pq`) на дата-центр DC2 `149.154.167.51`,
  успех — ответ `resPQ` с нашим nonce (тайм-аут и попытки — как у пинга). Сайт telegram.org и
  api.telegram.org приложение не использует: через часть узлов они медленные, а Telegram работает.
  Узел работает с этой точки, только если прошло всё. Одинаковые узлы (весь конфиг 1 в 1, разные только
  имена) проверяются один раз, результат получают все;
- через узлы РФ (в имени флаг 🇷🇺 или слово РФ, Россия, RF, Russia) — вместо Telegram Госуслуги (не меньше
  5 000 байт: адресам дата-центров они отдают короткую страницу) и Т-Банк (17 000). YouTube проверяется,
  но его провал узел не роняет. Сайт Т-Банка — на сертификате Минцифры: он в образе, доверяем ему только для `tbank.ru`;
- напрямую, без VPN — MAX, Яндекс, Cloudflare, Telegram и YouTube: есть ли у точки интернет
  и режет ли её сеть.

### Переменные окружения точки

Значения по умолчанию — для последней версии (`latest`).

**Точка NPVPN (задан `REPORT_URL`) читает из env только `SUBSCRIPTION_URL`, `REPORT_URL`, `REPORT_TOKEN`,
`PROBE_SLUG`** (и необязательные `PROBE_REGION`, `PROBE_CITY`, а также `XRAY_*`, `METRICS_*`, `WEB_*`,
`LOG_LEVEL`, `RUN_ONCE` — они не меняют, что проверяется), а для Lifetime (NPVPN-2402) — `LIFETIME_ENABLED`,
`LIFETIME_XRAY_START_PORT`, `FOREIGN_SUBSCRIPTION_URL`, `FOREIGN_HWID`. Все `SUBSCRIPTION_*`, кроме адреса, все `PROXY_*`,
остальные `LIFETIME_*` и `FOREIGN_*` берутся из таблицы ниже: все точки шлют в один дашборд и должны проверять одинаково. Если такие переменные
остались в старом `probe.env`, при старте в логе будет `Ignoring …` — удалите их. Без `REPORT_URL` (обычный
xray-checker) таблица — значения по умолчанию, env их меняет.

| Переменная | Назначение | По умолчанию |
| --- | --- | --- |
| `SUBSCRIPTION_URL` | Источник списка узлов. Поддерживаются URL подписки, base64, `file://`, `folder://` и несколько источников через запятую. | Обязательна |
| `SUBSCRIPTION_JSON_FORMAT` | Запрашивает у панели полные JSON-конфигурации узлов. | `true` |
| `SUBSCRIPTION_UPDATE` | Обновляет подписку перед каждым циклом проверки. | `true` |
| `SUBSCRIPTION_UPDATE_INTERVAL` | Совместимость со старыми конфигурациями. Частоту обновления задаёт цикл проверки. | `300` |
| `PROXY_CHECK_INTERVAL` | Интервал между циклами проверки узлов в секундах. | `120` |
| `PROXY_CHECK_METHOD` | Метод проверки. `download` скачивает адреса через узел, `ip` сравнивает внешний IP с IP через узел, `status` проверяет HTTP-ответ. | `download` |
| `PROXY_DOWNLOAD_URL` | Адреса через запятую, которые скачиваются через каждый узел при методе `download`. | Cloudflare, YouTube |
| `PROXY_DOWNLOAD_TIMEOUT` | Таймаут скачивания одного адреса в секундах. | `12` |
| `PROXY_DOWNLOAD_MIN_SIZE` | Сколько байт должно скачаться через узел. Больше 16 КБ: на них сеть замораживает соединение. Считаются байты без сжатия; дальше порога качается не больше ~8 КБ. | `17000` |
| `PROXY_DOWNLOAD_URL_CENSOR` | Адреса через запятую, которые точка скачивает напрямую, без VPN: есть ли у неё интернет и что режет её сеть. Если YouTube или Telegram открылись напрямую, точка негодная: узлы через неё не проверяются, пока сеть снова не начнёт их резать. | MAX, Яндекс, Cloudflare, Telegram, YouTube |
| `PROXY_DOWNLOAD_CENSOR_MIN_SIZE` | Сколько байт должно скачаться напрямую. | `18000` |
| `PROXY_PING_URL` | Пинг через каждый узел как в клиенте INCY, адреса через запятую, каждый проверяется отдельно: GET без перенаправлений, успех — ответ 200–399 не позже `PROXY_PING_TIMEOUT`. Первая попытка прошла — пинг прошёл; не прошла — нужны 2 удачные из 3: один случайный медленный ответ проход не валит. Пустое значение выключает пинг. | `https://www.gstatic.com/generate_204` |
| `PROXY_PING_TIMEOUT` | Сколько секунд ждать ответа на одну попытку пинга. В INCY n/a после 3 с; у нас 8, чтобы медленный, но рабочий хост не давал алертов. | `8` |
| `PROXY_TELEGRAM_DC_URL` | Telegram через каждый узел как в приложении: POST `req_pq` (MTProto) на дата-центр, успех — `resPQ` с нашим nonce. Тайм-аут `PROXY_PING_TIMEOUT`, попытки — как у пинга. Часть после `#` — метка в отчёте (по слову telegram дашборд узнаёт колонку). Пустое значение выключает проверку. | `http://149.154.167.51/api#telegram-dc2` |
| `PROXY_RU_URL` | Сайты, которые вдобавок скачиваются через узлы РФ (по имени). Telegram у таких узлов не проверяется, YouTube не роняет узел. Пустое значение — узлы РФ проверяются как все. | Госуслуги, Т-Банк |
| `PROXY_SITES_EVERY` | Сайты (`PROXY_DOWNLOAD_URL`) и выходной IP через узел берутся раз в столько секунд, между ними в отчёт идёт прошлый результат сайтов. Пинг и Telegram — каждый проход; узел упал или ожил — сайты сразу. `0` — каждый проход. У работающего LTE своё расписание. | `300` |
| `PROXY_LTE_MATCH` | Узлы с этим в имени — с дорогим трафиком: пока работают, проверяются реже. Пусто — как все. | `[LTE]` |
| `PROXY_LTE_EVERY_RUNS` | Рабочий LTE-узел проверяется раз в столько проходов (при проходе в 2 минуты — раз в 30 минут). Не прошёл — каждый проход. | `15` |
| `PROXY_LTE_HEAVY_EVERY` | Сайты через рабочий LTE-узел скачиваются раз в столько его проверок (раз в час), остальные проверки — только пинг и Telegram. | `2` |
| `PROXY_IP_CHECK_URL` | URL сервиса, возвращающего IP в виде текста: публичный IP точки и метод `ip`. | `https://api.ipify.org?format=text` |
| `PROXY_STATUS_CHECK_URL` | URL для HTTP GET при методе `status`. Успешным считается ответ 2xx. | `http://cp.cloudflare.com/generate_204` |
| `PROXY_TIMEOUT` | Таймаут HTTP-запроса для методов `ip` и `status` в секундах. | `30` |
| `PROXY_RESOLVE_DOMAINS` | Разрешает домены узлов в IP-адреса и создаёт отдельную конфигурацию для каждого IP. IPv6-адреса проверяются, только если IPv6 есть у самой точки; к имени такого узла добавляется ` IPv6`. | `true` |
| `SIMULATE_LATENCY` | Добавляет измеренную задержку в ответы `/config/{id}`. | `true` |
| `XRAY_START_PORT` | Первый локальный порт SOCKS5. Следующим узлам назначаются порты по порядку. | `10000` |
| `XRAY_LOG_LEVEL` | Уровень логов Xray Core. Допустимые значения — `debug`, `info`, `warning`, `error`, `none`. | `none` |
| `METRICS_HOST` | Адрес прослушивания веб-интерфейса, API и метрик. | `0.0.0.0` |
| `METRICS_PORT` | Порт веб-интерфейса, API и метрик. | `2112` |
| `METRICS_PROTECTED` | Включает Basic Auth для защищённых маршрутов. | `false` |
| `METRICS_USERNAME` | Имя пользователя Basic Auth. | `metricsUser` |
| `METRICS_PASSWORD` | Пароль Basic Auth. При включении Basic Auth задайте свой пароль. | `MetricsVeryHardPassword` |
| `METRICS_INSTANCE` | Значение метки `instance` в Prometheus. | Пусто |
| `METRICS_PUSH_URL` | URL Prometheus Pushgateway для отправки метрик. | Пусто |
| `METRICS_BASE_PATH` | Префикс путей веб-интерфейса и API, например `/xray`. | Пусто |
| `WEB_SHOW_DETAILS` | Показывает IP-адреса и порты узлов в веб-интерфейсе. | `false` |
| `WEB_PUBLIC` | Открывает дашборд без авторизации при `METRICS_PROTECTED=true`. | `false` |
| `WEB_CUSTOM_ASSETS_PATH` | Путь к пользовательским файлам веб-интерфейса. | Пусто |
| `REPORT_URL` | URL приёма отчётов во внешнем мониторинге. Пустое значение отключает отправку. | Пусто |
| `REPORT_TOKEN` | Bearer-токен для отправки отчётов. Обязателен при заданном `REPORT_URL`. | Пусто |
| `PROBE_SLUG` | Уникальное имя точки. Обязательно при заданном `REPORT_URL`. | Пусто |
| `PROBE_REGION`, `PROBE_CITY` | Необязательные подписи; дашборд берёт регион и оператора по публичному IP точки. | Пусто |
| `LOG_LEVEL` | Уровень логов Xray Checker. Допустимые значения — `debug`, `info`, `warn`, `error`, `none`. | `info` |
| `RUN_ONCE` | Завершает процесс после одного цикла проверки. | `false` |
| `LIFETIME_ENABLED` | Lifetime (дашборд Xray Config Lifetime): после каждого основного прохода свои конфиги уходят в `/xray-lifetime/report` (жив — прошла основная проверка YouTube через хост, у хоста РФ — YouTube или Т-Банка), раз в 2 ч — проход по чужим подпискам. | `false` |
| `FOREIGN_SUBSCRIPTION_URL` | Чужие подписки через запятую; каждую качаем с `FOREIGN_HWID`, при отказе — с UA Happ, иначе последний удачный список. Через конфиг — до 20 000 байт `https://www.youtube.com/`, до 3 попыток. | Пусто |
| `FOREIGN_HWID` | HWID для чужих подписок (секрет). | Пусто |
| `LIFETIME_XRAY_START_PORT` | Первый локальный порт xray для прохода Lifetime (свой xray, не мешает основному). | `20000` |

### Docker без отправки отчётов

```bash
docker run -d \
  --pull always \
  -e SUBSCRIPTION_URL=https://your-subscription-url/sub \
  -p 2112:2112 \
  npvpn/xray-checker:latest
```

Веб-интерфейс и метрики — на порту `2112`.

### Docker Compose

```yaml
services:
  xray-probe:
    image: npvpn/xray-checker:latest
    pull_policy: always   # обновить точку — docker compose up -d
    restart: unless-stopped
    env_file: probe.env   # те же четыре переменные, что выше
```

Подробная документация по установке и настройке доступна на [xray-checker.kutovoy.dev](https://xray-checker.kutovoy.dev/ru/intro/quick-start)

## 📈 Статистика проекта

<a href="https://star-history.com/#kutovoys/xray-checker&Date">
 <picture>
   <source media="(prefers-color-scheme: dark)" srcset="https://api.star-history.com/svg?repos=kutovoys/xray-checker&type=Date&theme=dark" />
   <source media="(prefers-color-scheme: light)" srcset="https://api.star-history.com/svg?repos=kutovoys/xray-checker&type=Date" />
   <img alt="Star History Chart" src="https://api.star-history.com/svg?repos=kutovoys/xray-checker&type=Date" />
 </picture>
</a>

## 🤝 Участие в разработке

Мы рады любому вкладу в развитие Xray Checker! Если вы хотите помочь:

1. Сделайте форк репозитория
2. Создайте ветку для ваших изменений
3. Внесите изменения и протестируйте их
4. Создайте Pull Request

Подробнее о том, как внести свой вклад, читайте в [руководстве для контрибьюторов](https://xray-checker.kutovoy.dev/ru/contributing/development-guide).

<p align="center">
Спасибо всем контрибьюторам, которые помогли улучшить Xray Checker:
</p>
<p align="center">
<a href="https://github.com/kutovoys/xray-checker/graphs/contributors">
  <img src="https://contrib.rocks/image?repo=kutovoys/xray-checker" />
</a>
</p>
<p align="center">
  Сделано с помощью <a rel="noopener noreferrer" target="_blank" href="https://contrib.rocks">contrib.rocks</a>
</p>

---

## Рекомендация VPN

Для безопасного и надежного доступа в интернет мы рекомендуем [BlancVPN](https://getblancvpn.com/pricing?promo=klugscl&ref=xc-readme). Используйте промокод `KLUGSCL` для получения скидки 15% на вашу подписку.
