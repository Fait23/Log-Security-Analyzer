# Log-Security-Analyzer

Небольшой Python-инструмент для базового анализа логов авторизации (SSH / Linux `auth.log`) и выявления подозрительной активности (попыток подбора паролей / Brute-Force).

## Задача и функциональность
* Парсинг строк логов с помощью регулярных выражений (`re`) для извлечения IP-адресов и событий неудачного входа (`Failed password`, `Invalid user`).
* Подсчёт количества неудачных попыток по каждому IP-адресу (`collections.Counter`).
* Автоматическая маркировка подозрительных IP при превышении порога попыток (`Possible Brute-Force`).
* Формирование итогового отчёта в консоли и сохранение в файл `security_report.txt`.

## Технологии
* **Язык:** Python 3 (стандартная библиотека: `re`, `collections`, `datetime`)
* **Направление:** SOC / Log Analysis / Автоматизация информационной безопасности

## Как запустить
1. Склонируйте репозиторий:
   ```bash
   git clone [https://github.com/Fait23/Log-Security-Analyzer.git](https://github.com/Fait23/Log-Security-Analyzer.git)
   cd Log-Security-Analyzer
