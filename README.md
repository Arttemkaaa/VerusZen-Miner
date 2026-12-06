# VerusZen Miner 0.2.0

CPU-майнер VerusHash 2.3 для Ubuntu 24.04 x86-64. Один ELF выбирает ядро через CPUID с учётом состояния AVX, разрешённого ОС. Программа запускается от обычного пользователя и отправляет шары только на указанные пулы.

## Запуск

Выполните из каталога `dist` или из распакованного релиза.

```bash
sha256sum -c SHA256SUMS
./veruszen --self-test
./veruszen --benchmark --threads 31 --seconds 20
```

Установка универсальной сборки на Ubuntu 24.04 x86‑64 из каталога со скачанным архивом в одну строку. Для Ryzen 9950X доступен отдельный архив `veruszen-0.2.0-linux-x86_64-zen5.tar.gz`.

```bash
vz_tmp="$(mktemp -d)" && tar -xzf ./veruszen-0.2.0-linux-x86_64-universal.tar.gz -C "$vz_tmp" && (cd "$vz_tmp/veruszen-0.2.0" && sha256sum -c SHA256SUMS && sudo install -D -m 0755 veruszen /usr/local/bin/veruszen-0.2.0-universal)
```

Установка непосредственно из GitHub Releases с проверкой SHA‑256. Для Ryzen 9950X можно указать `vz_variant=zen5`.

```bash
vz_variant=universal; vz_asset="veruszen-0.2.0-linux-x86_64-$vz_variant"; vz_tmp="$(mktemp -d)" && (cd "$vz_tmp" && wget -nv "https://github.com/Arttemkaaa/VerusZen-Miner/releases/download/v0.2.0/$vz_asset" "https://github.com/Arttemkaaa/VerusZen-Miner/releases/download/v0.2.0/SHA256SUMS" && sha256sum -c --ignore-missing SHA256SUMS && sudo install -D -m 0755 "$vz_asset" "/usr/local/bin/veruszen-0.2.0-$vz_variant")
```

Запуск с явным количеством потоков и именем воркера из hostname.

```bash
/usr/local/bin/veruszen-0.2.0-universal --pool stratum+tcp://vrsc.bobfarm.icu:3335 --wallet YOUR_VRSC_ADDRESS --threads 31 --worker "$(hostname)"
```

```bash
./veruszen \
  --pool stratum+tcp://vrsc.bobfarm.icu:3335 \
  --pool stratum+tcp://vrsc.bobfarm.icu:3334 \
  --pool stratum+tcp://vrsc.bobfarm.icu:3333 \
  --pool stratum+tcp://eu.luckpool.net:3960 \
  --wallet YOUR_VRSC_ADDRESS --password x --threads 31
```

Имя воркера берётся из hostname. `--worker worker-name` задаёт его явно. В `mining.authorize` и `mining.submit` клиент передаёт один и тот же `ADDRESS.worker-name`. Пулы используются по порядку. При обрыве сокета, неудачной авторизации или отсутствии подходящих заданий клиент переключается на следующий адрес и увеличивает интервал при повторных сбоях. Подключение к работающему резервному пулу сохраняется до обрыва.

Статистика доступна через `curl -s http://127.0.0.1:4048/status`. `--api-port 0` отключает HTTP. `--thread-stats` добавляет счётчик хешей каждого потока. `--debug` выводит смену заданий, целевой хеш и идентификаторы шар. `--seconds N` завершает майнинг через заданное число секунд. Ctrl+C и SIGTERM останавливают все потоки.

## Сборка и проверка

```bash
sudo apt-get install build-essential cmake libboost-dev nlohmann-json3-dev python3
bash build.sh
```

В `build/veruszen` появляется универсальный бинарник. Параметры поставляемой сборки приведены в [отчёте 0.2.0](results/0.2.0/REPORT.md). `-mtune` меняет планирование инструкций, сохраняя базовую ISA и runtime dispatch. Для сравнения доступны `VERUSZEN_TUNE=generic`, `znver2`, `znver3`, `znver4` и, с поддерживающим компилятором, `znver5`. `VERUSZEN_LTO=OFF` отключает LTO, `VERUSZEN_CL_PRECOMPUTE=OFF` возвращает исходную последовательность XOR в прежнем цикле CLHash. `BUILD_DIR=build-zen4` задаёт отдельный каталог. Для другого компилятора задайте `CC` и `CXX` при первом конфигурировании каталога.

`VERUSZEN_ISOLATE_ISA=ON` исключает вычислительные модули из LTO. Этот режим используется в универсальной поставке. Для повторения исходного профиля быстрой сборки используйте `VERUSZEN_ISOLATE_ISA=OFF` и Clang 19 с `VERUSZEN_TUNE=znver5`. Поддержка проверена на [матрице CPU](results/0.2.0/COMPATIBILITY.md).

`--self-test` сверяет опубликованный вектор VerusCoin/verushash-node и проверяет каждый доступный вычислительный путь против переносимого потокового хешера. Проверяются разные длины входа, повторное использование рабочего ключа, нулевой и максимальный 64-битный nonce. Интеграционный тест поднимает локальный пул, проверяет валидность отправленной шары эталонным хешером и проверяет failover, задержанные и переупорядоченные ответы, повтор `clean`-задания, смену extranonce, сложность и остановку по SIGINT.

`python3 tests/upstream.py /path/to/VerusCoin` сравнивает исходники эталонных функций с локальным checkout тега `v1.3.0`. `tests/benchmark_pool.py` запускает фиксированное VerusHash 2.3 задание через loopback для сравнения VerusZen и VAIM.

Трёхраундовое сравнение можно повторить через `tests/compare_local.py` с локальной копией VAIM. Скрипт использует `/usr/bin/time` из пакета `time`.

```bash
python3 tests/compare_local.py --vaim ./vaim --out ./bench --threads 31 --candidate VZ020=./veruszen,interleave2
```

## Ядра и потоки

| Режим | Инструкции в горячем пути |
|---|---|
| `portable` | Базовый x86-64, программные AES и CLMUL |
| `aes` | AES-NI, PCLMULQDQ, SSSE3, SSE4.1 |
| `aes-avx` | AES и CLMUL с VEX-кодировкой в CLHash, допуск по AVX2 ОС и CPU |
| `vaes256` | AES-NI/PCLMULQDQ в CLHash и 256-битный VAES в финале Haraka |
| `vaes512` | AES-NI/PCLMULQDQ в CLHash и 512-битный VAES в финале Haraka |
| `vaes512-avx` | VEX-кодировка в CLHash и 512-битный VAES в финале Haraka |
| `journal` | AES-NI/PCLMUL в VEX, один хеш и обратный журнал мутаций ключа |
| `interleave2` | Два независимых хеша, раунды чередуются, инструкции AES‑NI и PCLMUL |
| `vpcl256` | Два независимых хеша и VPCLMULQDQ 256 в общей части раунда |
| `vaes-vpcl256` | Два независимых хеша, VPCLMULQDQ 256, VAES в AES-ветках и финале Haraka |
| `vaes-vpcl512` | Четыре независимых хеша, VPCLMULQDQ 512, VAES в AES-ветках и финале Haraka |

`auto` выбирает `interleave2` для AMD Family 1Ah при доступном AVX2. Для остальных машин последовательно проверяются `aes-avx`, `aes` и `portable`. `--kernel` позволяет выбрать режим вручную. Все пути кешируют Haraka-состояние и базовый ключ для задания. Новые ядра записывают прежнее содержимое только двух затронутых слотов каждого раунда и восстанавливают его в обратном порядке. Каждый хеш в пакете использует собственный изменяемый ключ. Один атомарный счётчик выдаёт диапазоны по 1024 nonce и сохраняет позицию при смене задания, цели или подключения. Кандидаты проверяются по всей 256-битной цели.

По умолчанию майнер использует разрешённые процессу CPU. Pinning выбирает по одному логическому потоку на ядро, затем SMT-соседей. `--placement spread` чередует видимые группы L3 внутри каждой из этих фаз. `--placement compact` выбирает по порядку CPU ID. `--no-affinity` оставляет размещение планировщику. `taskset` и `numactl` позволяют ограничить маску на уровне процесса. Выделение и заполнение рабочего ключа происходят после привязки потока, через обычный Linux first touch.

## Stratum и метрики

Поддерживается Verus/Equihash Stratum по TCP. `mining.set_target` задаёт точную 256-битную цель. `mining.set_difficulty` переводится в цель для следующего задания. По умолчанию используется Equihash diff-1 из открытого пула VerusCoin. Для пула с другой шкалой можно указать `--diff1-target HEX`. Имя хоста и пароль передаются по TCP в открытом виде. Для сборки поддерживается `SOLUTION_VERUSV9` с 1344-байтным решением, включая PBaaS.

До 64 запросов отправки одновременно ожидают ответ. Истечение `--share-timeout` увеличивает `unconfirmed`. Переподключение следует за потерей соединения или истечением `--job-timeout`. После смены чистого задания старые кандидаты удаляются из очереди отправки. Уже отправленные запросы могут получить ответ со старым ID. Повторной отправки после тайм-аута или обрыва нет.

`shares.rejected` включает ответы `stale` и `duplicate`, а `local_stale` и `queue_dropped` отражают решения самого клиента. `pool_rtt_ms` показывает сглаженное время ответа на отправку. `hashrate.total_hs` учитывает полное время работы процесса. `pool_effective_hs` оценивается по суммарной ожидаемой работе принятых шар за 60 и 900 секунд. При нескольких шарах дисперсия этой оценки велика.

Три сравнительных раунда каждого нового режима, сравнение компиляторов и ограничения описаны в [отчёте 0.2.0](results/0.2.0/REPORT.md). Исходная проверка BOBfarm и разбор VAIM сохранены в [отчёте 0.1.0](results/REPORT.md). Для 0.2.0 проверка Stratum выполнялась локально. Физические EPYC и многонодовая NUMA остаются за пределами измеренной конфигурации.

## Лицензии

Общий код проекта распространяется по MIT. Производное пакетное ядро `src/hash_parallel.cpp` и варианты CLHash распространяются по Apache-2.0. В `vendor` сохранены исходные уведомления и полный текст Apache-2.0. Код Haraka, адаптеры VerusHash и вспомогательные типы содержат уведомления MIT. Заголовки Boost и nlohmann/json используются при сборке под их собственными лицензиями. VAIM, Primo, nheqminer и ccminer использовались для исследования и сравнения.
