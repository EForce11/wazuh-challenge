# Bölüm 1: Mimikatz tespiti ve karantina

Yazı: [Wazuh ile Lab Kurdum](https://emirfurkan.com/wazuh-ile-lab-kurdum-kvm-test-ve-ilk-deneyimlerim-wazuh-challenge-1/)

**Ortam:** Wazuh 4.14.5 (Docker single-node), Windows 10 LTSC 2021 agent, Sysmon.
Sysmon yapılandırması: [SwiftOnSecurity/sysmon-config](https://github.com/SwiftOnSecurity/sysmon-config)

| Dosya | Nereye |
|---|---|
| `rules/local_rules.xml` | Manager: `/var/ossec/etc/rules/local_rules.xml` |
| `config/manager-active-response.xml` | Manager `ossec.conf` (Docker'da `single-node/config/wazuh_cluster/wazuh_manager.conf`) |
| `config/agent-sysmon-localfile.xml` | Windows agent `ossec.conf` |
| `quarantine/` | Derlenen exe, agent'ta `C:\Program Files (x86)\ossec-agent\active-response\bin\` |

## Derleme

```bash
cd quarantine
GOOS=windows GOARCH=amd64 go build -o quarantine-malware.exe .
```

Exe adı, `manager-active-response.xml` içindeki `<executable>` ile aynı olmalı.
Değişikliklerden sonra manager'ı ve agent'ı yeniden başlat.
