# Уязвимости и атаки на информационные системы — Чернецов Артем

**Чернецов Артем**

Стенд VMware Workstation Pro. Kali Linux `192.168.250.10` и учебная Metasploitable 2 `192.168.250.20` находились в частном LAN Segment `SecurityLab`. Все сетевые пробы направлены на эту Metasploitable 2.

## Задание №1. Инвентаризация TCP-служб

Nmap 7.99 проверил TCP-порты 1–65535. Повторный проход с определением версий проверял только открытые порты. Первый проход обнаружил **30 открытых портов**. Результат с версиями сохранён отдельно. [Полный список портов](results/tcp-ports.txt) · [Результаты определения версий](results/tcp-services.txt)

### Сетевые службы

| Порт | Служба Nmap | Обнаруженный продукт и версия |
|---|---|---|
| 21/tcp | ftp | vsftpd 2.3.4 |
| 22/tcp | ssh | OpenSSH 4.7p1 Debian 8ubuntu1 (protocol 2.0) |
| 23/tcp | telnet | Linux telnetd |
| 25/tcp | smtp | Postfix smtpd |
| 53/tcp | domain | ISC BIND 9.4.2 |
| 80/tcp | http | Apache httpd 2.2.8 ((Ubuntu) DAV/2) |
| 111/tcp | rpcbind | 2 (RPC #100000) |
| 139/tcp | netbios-ssn | Samba smbd 3.X - 4.X (workgroup: WORKGROUP) |
| 445/tcp | netbios-ssn | Samba smbd 3.X - 4.X (workgroup: WORKGROUP) |
| 512/tcp | exec | netkit-rsh rexecd |
| 513/tcp | login | OpenBSD or Solaris rlogind |
| 514/tcp | shell | Netkit rshd |
| 1099/tcp | java-rmi | GNU Classpath grmiregistry |
| 1524/tcp | bindshell | Metasploitable root shell |
| 2049/tcp | nfs | 2-4 (RPC #100003) |
| 2121/tcp | ftp | ProFTPD 1.3.1 |
| 3306/tcp | mysql | MySQL 5.0.51a-3ubuntu5 |
| 3632/tcp | distccd | distccd v1 ((GNU) 4.2.4 (Ubuntu 4.2.4-1ubuntu4)) |
| 5432/tcp | postgresql | PostgreSQL DB 8.3.0 - 8.3.7 |
| 5900/tcp | vnc | VNC (protocol 3.3) |
| 6000/tcp | X11 | (access denied) |
| 6667/tcp | irc | UnrealIRCd |
| 6697/tcp | irc | UnrealIRCd |
| 8009/tcp | ajp13 | Apache Jserv (Protocol v1.3) |
| 8180/tcp | http | Apache Tomcat/Coyote JSP engine 1.1 |
| 8787/tcp | drb | Ruby DRb RMI (Ruby 1.8; path /usr/lib/ruby/1.8/drb) |
| 34018/tcp | mountd | 1-3 (RPC #100005) |
| 36831/tcp | java-rmi | GNU Classpath grmiregistry |
| 39082/tcp | nlockmgr | 1-4 (RPC #100021) |
| 39570/tcp | status | 1 (RPC #100024) |

Диапазоны версий и идентификаторы протоколов указаны в том виде, в каком их выдал Nmap. Версию продукта нельзя вывести из одного номера версии протокола.

![Файл с фактическим выводом Nmap в Kali](img/tcp-services.png)

### Потенциальные уязвимости по версиям

| Порт | Служба и версия | Что может быть затронуто | CVE и источник |
|---|---|---|---|
| 21/tcp | vsftpd 2.3.4 | В определённых дистрибутивах релиза содержался бэкдор. Баннер показывает версию, происхождение сборки не установлено. | [CVE-2011-2523, NVD](https://nvd.nist.gov/vuln/detail/cve-2011-2523) · [Debian](https://security-tracker.debian.org/tracker/CVE-2011-2523) |
| 53/tcp | ISC BIND 9.4.2 | Недостаточная случайность исходящих DNS-запросов может позволить отравить кэш рекурсивного резолвера. Применимость зависит от режима работы и патчей пакета. | [CVE-2008-1447, NVD](https://nvd.nist.gov/vuln/detail/cve-2008-1447) · [ISC](https://kb.isc.org/aa-00924) |
| 80/tcp | Apache httpd 2.2.8 (Ubuntu) | Обработка перекрывающихся диапазонов HTTP может исчерпать память или процессорное время. Ubuntu выпускала исправление с тем же номером версии Apache, поэтому нужен точный номер пакета. | [CVE-2011-3192, NVD](https://nvd.nist.gov/vuln/detail/cve-2011-3192) · [Ubuntu](https://ubuntu.com/security/CVE-2011-3192) |

Совпадения установлены по версиям и опубликованным описаниям. Эксплуатация и проверка применимости CVE к конкретной сборке не проводились. В отчёте приведены ссылки на бюллетени, без ссылок на код эксплойтов.

## Задание №2. SYN, FIN, Xmas и UDP

В каждом сеансе `dumpcap` записывал TCP, UDP и ICMP с участием лабораторного IP на интерфейсе Kali `eth0`. Захваты открыты в Wireshark. Номера кадров ниже относятся к отдельному файлу каждого сеанса. Для TCP использовались одни и те же порты, `22/tcp` и `65000/tcp`.

### SYN

Кадры 1–2 содержат SYN-пробы (`0x0002`). Сервер ответил SYN/ACK (`0x0012`, кадр 3) с порта 22 и RST/ACK (`0x0014`, кадр 4) с порта 65000. Кадр 5 содержит RST от Kali после SYN/ACK. TCP-рукопожатие с портом 22 не завершилось. [Вывод Nmap](results/syn-scan.txt) · [Поля кадров](results/syn-packets.txt)

![Wireshark, SYN, SYN/ACK и RST](img/syn-wireshark.png)

### FIN

Кадры 1, 2 и 4 содержат FIN (`0x0001`). Сервер ответил RST/ACK с порта 65000 в кадре 3. С порта 22 ответа не было даже после повторной пробы в кадре 4, поэтому состояние для этого режима — `open|filtered`. Такое молчание не позволяет отличить ожидаемое поведение открытого порта от отбрасывания пробы фильтром. [Вывод Nmap](results/fin-scan.txt) · [Поля кадров](results/fin-packets.txt)

![Wireshark, FIN и RST/ACK](img/fin-wireshark.png)

### Xmas

Кадры 1, 2 и 4 содержат сочетание FIN, PSH и URG (`0x0029`). Ответ сервера на порт 65000 — RST/ACK в кадре 3. Порт 22 снова не ответил на первую и повторную пробу. Nmap показал `open|filtered`. [Вывод Nmap](results/xmas-scan.txt) · [Поля кадров](results/xmas-packets.txt)

![Wireshark, FIN/PSH/URG и RST/ACK](img/xmas-wireshark.png)

### UDP

У UDP нет TCP-флагов. Metasploitable вернула ответы с 137/udp (кадры 9, 11, 13) и 53/udp (кадры 15, 17, 19). На запрос к 65000/udp (кадр 7) сервер ответил ICMP Destination Unreachable, тип 3, код 3 (кадр 8). Остальные ICMP тип 3/код 3 в этом захвате направлены от Kali к Metasploitable и относятся к обратным UDP-ответам. При классификации 65000 учитывается направление и вложенный исходный UDP-заголовок. [Вывод Nmap](results/udp-scan.txt) · [Поля кадров](results/udp-packets.txt)

![Wireshark, ответы UDP и ICMP Port Unreachable](img/udp-wireshark.png)

### Сравнение режимов

| Режим | Запрос | Порт с работающей службой | Закрытый порт | Интерпретация молчания |
|---|---|---|---|---|
| SYN | TCP SYN | 22/tcp — SYN/ACK, `open` | 65000/tcp — RST/ACK, `closed` | После повторов Nmap обычно указывает `filtered`. |
| FIN | TCP FIN | 22/tcp — без ответа, `open\|filtered` | 65000/tcp — RST/ACK, `closed` | Состояние `open\|filtered`: стек не ответил либо проба была отброшена. |
| Xmas | TCP FIN + PSH + URG | 22/tcp — без ответа, `open\|filtered` | 65000/tcp — RST/ACK, `closed` | Состояние `open\|filtered` по той же причине. |
| UDP | UDP-запросы | 53/udp и 137/udp — ответы UDP, `open` | 65000/udp — ICMP тип 3/код 3, `closed` | Обычно `open\|filtered`: служба может молча отбросить запрос, либо фильтр может скрыть ответ. |

Поведение Nmap при отсутствии ответа и других ICMP-ошибках описано в [официальном руководстве](https://nmap.org/book/man-port-scanning-techniques.html).

### Выводы

SYN однозначно различил открытый и закрытый TCP-порты на этом стенде. FIN и Xmas подтвердили закрытый порт, однако одного их результата недостаточно для подтверждения открытого порта 22. В UDP ответ приложения подтвердил доступность 53 и 137, а ICMP Port Unreachable от сервера подтвердил закрытый порт 65000.

Полные файлы `syn-scan.pcapng`, `fin-scan.pcapng`, `xmas-scan.pcapng` и `udp-scan.pcapng` сохранены локально. На GitHub опубликованы текстовые результаты, поля кадров и скриншоты.
