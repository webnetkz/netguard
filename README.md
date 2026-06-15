# netguard

Консольная утилита — файрвол с белым списком приложений.  
Блокирует **весь** трафик (включая Apple/iCloud/APN), разрешает только выбранным приложениям.

Поддержка: **macOS** (через `pf`) и **Linux** (через `iptables`/`ip6tables`).

---

## Установка

```bash
# Скопировать в PATH
 sudo cp -r ./netguard /usr/local/bin
 sudo chmod +x /usr/local/bin/netguard/netguard.sh
 sudo ln -s /usr/local/bin/netguard/netguard.sh /usr/local/bin/ntg
```

---

## Использование

```bash
# Добавить приложения в белый список
ntg allow curl
ntg allow firefox
ntg allow ssh
ntg allow python3

# Включить (блокирует всё, кроме списка)
sudo ntg on

# Посмотреть статус и список
ntg status
ntg list

# Добавить ещё приложение и обновить правила
ntg allow wget
sudo ntg reload

# Удалить из белого списка
ntg block firefox

# Выключить файрвол
sudo ntg off
```

---

## Как работает

### macOS (`pf`)
- Добавляет anchor `netguard` в `/etc/pf.conf`
- Правило по умолчанию: `block drop all`
- Разрешает loopback (`lo0`)
- Для каждого приложения в списке — правило `pass out`
- Бэкап `/etc/pf.conf` сохраняется как `/etc/pf.conf.netguard.bak`

### Linux (`iptables`)
- Очищает цепочку `OUTPUT`
- Разрешает loopback и `ESTABLISHED` соединения
- Для каждого приложения — правило по UID процесса и имени команды
- Политика по умолчанию: `OUTPUT DROP`
- Бэкап правил: `~/.config/netguard/iptables.bak`

---

## Конфиг

Конфиг хранится в `~/.config/netguard/`:

```
~/.config/netguard/
  whitelist.conf   # список приложений (формат: name|/path/to/bin)
  state            # текущее состояние (on/off)
  iptables.bak     # бэкап правил iptables (Linux)
```

---

## Предупреждения

- `sudo netguard on` блокирует **весь** трафик, включая Apple-сервисы, iCloud, App Store, APN, NTP
- DNS тоже блокируется — если нужен DNS, добавьте: `netguard allow dns` (или явно разрешите порт 53 в системе)
- При работе через SSH сначала добавьте ssh в список, потом включайте файрвол
- После изменения белого списка выполните `sudo netguard reload`