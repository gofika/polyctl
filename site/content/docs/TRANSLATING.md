# Translating the documentation

The English pages are `README.md` and `docs/` of the repository. The translations are in `<code>/<page>.json`, one entry for each paragraph, heading, item of a list, cell of a table and comment in an example. `docs-texts.mjs` of the site writes the texts a language lacks into files, checks the translated files and keeps them:

```sh
cd site
node docs-texts.mjs                       # what each language lacks
node docs-texts.mjs todo /tmp/texts ja    # /tmp/texts/ja/01-overview.txt, ...
node docs-texts.mjs take /tmp/texts/ja    # reads the .done.txt files beside them
uv run --script fonts.py                  # the fonts get the new characters
```

## The files

A file has a line `@@ <key>` before each text. The translation has the same lines `@@ <key>` in the same order, each followed by the translated text, and is saved beside it as `<name>.done.txt`.

- One text is one paragraph on one line. A text of `@@ <key> comment` is a comment in an example: it has as many lines as the English one, each about as long, without the `#`.
- What is between backticks stays as it is, every one of them: commands, flags, names, values, what a command prints. Say a name in backticks again where the language needs it; leave none out.
- The address of a link and of a picture stays as it is: `[text](address)`, `![description](address)`. The text and the description are translated.
- `**bold**` and `*emphasis*` stay around the same words. In Chinese, Japanese and Korean keep punctuation and brackets out of the bold part, so that Markdown sees its end.
- Names of products and services stay in English: Route 53, Compute Engine, Let's Encrypt, Homebrew. Alibaba Cloud alone has a name of its own in Simplified Chinese (阿里云), Traditional Chinese (阿里雲) and Korean (알리바바 클라우드), the one the rest of the site uses. So do the words of a file (`profiles`, `defaults`) and column names (`VALUE`).
- A title of another page or section is translated the way that heading is.

## The language

Write what a technical writer of the language would write, for people who run servers. Every fact, condition, number and exception of the English text is in the translation, and nothing else. English sentences are dense here: take one apart rather than nesting it. No dashes between clauses where the language has a comma, a colon or a full stop.

| Language | Reader |
| --- | --- |
| id | Anda |
| de | du |
| es | tú, and words understood in Spain and Latin America |
| fr | vous |
| it | tu |
| pl | impersonal, or ty |
| pt | você, Brazilian |
| vi | bạn |
| tr | siz |
| ru | вы |
| ja | です・ます |
| zh | 你 |
| zh-hant | 你, words of Taiwan |
| ko | 합니다 |

In Chinese, Japanese and Korean put a space between the script and Latin letters, digits or backticks (Korean particles follow without one).

## Words

A word with another one in brackets has the brackets the first time in a page, and none after that.

| English | id | de | es | fr | it | pl | pt | vi | tr | ru | ja | zh | zh-hant | ko |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| account | akun | Account | cuenta | compte | account | konto | conta | tài khoản | hesap | аккаунт | アカウント | 账号 | 帳號 | 계정 |
| profile (of polyctl) | profil | Profil | perfil | profil | profilo | profil | perfil | profile | profil | профиль | プロファイル | profile | profile | 프로필 |
| platform | platform | Plattform | plataforma | plateforme | piattaforma | platforma | plataforma | nền tảng | platform | платформа | プラットフォーム | 平台 | 平台 | 플랫폼 |
| instance | instance | Instanz | instancia | instance | istanza | instancja | instância | instance | sunucu (instance) | инстанс | インスタンス | 实例 | 執行個體 | 인스턴스 |
| domain | domain | Domain | dominio | domaine | dominio | domena | domínio | tên miền | alan adı | домен | ドメイン | 域名 | 網域 | 도메인 |
| DNS record | record DNS | DNS-Eintrag | registro DNS | enregistrement DNS | record DNS | rekord DNS | registro DNS | bản ghi DNS | DNS kaydı | DNS-запись | DNS レコード | DNS 记录 | DNS 記錄 | DNS 레코드 |
| zone (DNS) | zona | Zone | zona | zone | zona | strefa | zona | zone | DNS bölgesi | зона | ゾーン | 区域（zone） | 區域（zone） | 존 |
| zone apex | apex zona | Zonen-Apex | ápex de la zona | apex de la zone | apice della zona | wierzchołek strefy | ápice da zona | gốc của zone | DNS bölgesinin kökü (apex) | корень зоны | ゾーンの頂点（apex） | 根域名（apex） | 根網域（apex） | 존 최상위(apex) |
| nameserver | nameserver | Nameserver | nameserver | serveur de noms | nameserver | serwer nazw | nameserver | nameserver | ad sunucusu | NS-сервер | ネームサーバー | 域名服务器 | 名稱伺服器 | 네임서버 |
| registrar | registrar | Registrar | registrador | registrar | registrar | rejestrator | registrador | nhà đăng ký tên miền | kayıt kuruluşu | регистратор | レジストラ | 注册商 | 註冊商 | 등록기관 |
| security group | security group | Sicherheitsgruppe | grupo de seguridad | groupe de sécurité | gruppo di sicurezza | grupa zabezpieczeń | grupo de segurança | security group | güvenlik grubu | группа безопасности | セキュリティグループ | 安全组 | 安全群組 | 보안 그룹 |
| firewall rule | aturan firewall | Firewall-Regel | regla de firewall | règle de pare-feu | regola firewall | reguła firewalla | regra de firewall | quy tắc tường lửa | güvenlik duvarı kuralı | правило файрвола | ファイアウォールルール | 防火墙规则 | 防火牆規則 | 방화벽 규칙 |
| load balancer | load balancer | Load Balancer | balanceador de carga | équilibreur de charge | load balancer | load balancer | balanceador de carga | load balancer | yük dengeleyici | балансировщик нагрузки | ロードバランサー | 负载均衡 | 負載平衡器 | 로드 밸런서 |
| listener | listener | Listener | listener | écouteur | listener | listener | listener | listener | dinleyici (listener) | слушатель (listener) | リスナー | 监听器 | 接聽程式 | 리스너 |
| target group | target group | Zielgruppe (Target Group) | grupo de destino | groupe cible | gruppo di destinazione | grupa docelowa | grupo de destino | target group | hedef grubu | целевая группа | ターゲットグループ | 目标组 | 目標群組 | 대상 그룹 |
| certificate | sertifikat | Zertifikat | certificado | certificat | certificato | certyfikat | certificado | chứng chỉ | sertifika | сертификат | 証明書 | 证书 | 憑證 | 인증서 |
| renew | memperpanjang | verlängern (Domain), erneuern (Zertifikat) | renovar | renouveler | rinnovare | odnowić | renovar | gia hạn | yenilemek | продлить | 更新 | 续期 | 續期 | 갱신 |
| credentials | kredensial | Zugangsdaten | credenciales | identifiants | credenziali | dane uwierzytelniające | credenciais | thông tin xác thực | kimlik bilgileri | учётные данные | 認証情報 | 凭据 | 憑據 | 자격 증명 |
| access key | access key | Access Key | clave de acceso | clé d’accès | chiave di accesso | klucz dostępu | chave de acesso | access key | erişim anahtarı | ключ доступа | アクセスキー | 访问密钥 | 存取金鑰 | 액세스 키 |
| log in, login | login | anmelden, Anmeldung | iniciar sesión, inicio de sesión | se connecter, connexion | accedere, accesso | zalogować się, logowanie | fazer login, login | đăng nhập | giriş yapmak, giriş | войти, вход | ログイン | 登录 | 登入 | 로그인 |
| keyring | keyring | Schlüsselbund | llavero | trousseau | portachiavi | pęk kluczy | chaveiro | keyring | anahtar zinciri | связка ключей | キーチェーン | 密钥环 | 金鑰圈 | 키체인 |
| sync | sinkronisasi | synchronisieren | sincronizar | synchroniser | sincronizzare | synchronizować | sincronizar | đồng bộ | eşitlemek | синхронизировать | 同期 | 同步 | 同步 | 동기화 |
| inventory (local list of resources) | inventaris | Bestandsliste | inventario | inventaire | inventario | spis zasobów | inventário | danh mục tài nguyên | envanter | список ресурсов | リソース一覧 | 本地资源清单 | 本機資源清單 | 리소스 목록 |
| region | region | Region | región | région | regione | region | região | region | bölge | регион | リージョン | 地域 | 地區 | 리전 |
| zone (of a region, where a server runs) | zone | Zone | zona | zone | zona | strefa | zona | zone | alt bölge (zone) | зона | ゾーン | 可用区 | 可用區域 | 영역 |
| project (Google Cloud) | project | Projekt | proyecto | projet | progetto | projekt | projeto | project | proje | проект | プロジェクト | 项目 | 專案 | 프로젝트 |
| disk | disk | Datenträger | disco | disque | disco | dysk | disco | ổ đĩa | disk | диск | ディスク | 磁盘 | 磁碟 | 디스크 |
| snapshot | snapshot | Snapshot | snapshot | snapshot | snapshot | snapshot | snapshot | snapshot | anlık görüntü | снапшот | スナップショット | 快照 | 快照 | 스냅샷 |
| key pair | key pair | Schlüsselpaar | par de claves | paire de clés | coppia di chiavi | para kluczy | par de chaves | key pair | anahtar çifti | пара ключей | キーペア | 密钥对 | 金鑰對 | 키 페어 |
| flag (of a command) | flag | Option | opción | option | opzione | opcja | opção | tùy chọn | seçenek | флаг | オプション | 选项 | 選項 | 옵션 |
| argument | argumen | Argument | argumento | argument | argomento | argument | argumento | đối số | argüman | аргумент | 引数 | 参数 | 引數 | 인자 |
| exit code | kode keluar | Exit-Code | código de salida | code de retour | codice di uscita | kod wyjścia | código de saída | mã thoát | çıkış kodu | код выхода | 終了コード | 退出码 | 結束代碼 | 종료 코드 |
| usage error | kesalahan pemakaian | falscher Aufruf | error de uso | erreur d’utilisation | errore d’uso | błąd użycia | erro de uso | lỗi cách dùng lệnh | kullanım hatası | ошибка в вызове команды | 使い方の誤り | 用法错误 | 用法錯誤 | 사용법 오류 |
| on a terminal | di terminal | im Terminal | en una terminal | dans un terminal | in un terminale | w terminalu | em um terminal | trong terminal | terminalde | в терминале | ターミナルでは | 在终端里 | 在終端機裡 | 터미널에서는 |
| non-interactive | non-interaktif | nicht interaktiv | no interactivo | non interactif | non interattivo | nieinteraktywny | não interativo | không tương tác | etkileşimsiz | неинтерактивный | 非対話 | 非交互 | 非互動 | 비대화형 |
| confirmation | konfirmasi | Bestätigung | confirmación | confirmation | conferma | potwierdzenie | confirmação | xác nhận | onay | подтверждение | 確認 | 确认 | 確認 | 확인 |
| preselected | sudah dipilih | vorausgewählt | preseleccionado | présélectionné | preselezionato | wstępnie zaznaczony | pré-selecionado | được chọn sẵn | önceden seçili | выбран заранее | 最初から選択済み | 已预选 | 已預先選取 | 미리 선택됨 |
| dry run | dry run | Probelauf | simulación | simulation | simulazione | próba na sucho | simulação | chạy thử | deneme çalıştırması | пробный запуск | ドライラン | 试运行 | 試執行 | 모의 실행 |
| default | bawaan | Standard, Vorgabe | predeterminado | par défaut | predefinito | domyślny | padrão | mặc định | varsayılan | по умолчанию | デフォルト | 默认 | 預設 | 기본값 |
| redirect rule | aturan pengalihan | Weiterleitungsregel | regla de redirección | règle de redirection | regola di reindirizzamento | reguła przekierowania | regra de redirecionamento | quy tắc chuyển hướng | yönlendirme kuralı | правило редиректа | リダイレクトルール | 重定向规则 | 重新導向規則 | 리디렉션 규칙 |
| transfer lock | kunci transfer | Transfersperre | bloqueo de transferencia | verrouillage de transfert | blocco del trasferimento | blokada transferu | bloqueio de transferência | khóa chuyển nhà đăng ký | transfer kilidi | блокировка переноса | 移管ロック | 转移锁 | 移轉鎖定 | 이전 잠금 |
| backup | backup | Backup | copia de seguridad | sauvegarde | backup | kopia zapasowa | backup | bản sao lưu | yedek | резервная копия | バックアップ | 备份 | 備份 | 백업 |
| automated backup | backup otomatis | automatisches Backup | copia de seguridad automática | sauvegarde automatique | backup automatico | automatyczna kopia zapasowa | backup automático | bản sao lưu tự động | otomatik yedek | автоматическая резервная копия | 自動バックアップ | 自动备份 | 自動備份 | 자동 백업 |
| on-demand backup | backup on-demand | On-Demand-Backup | copia de seguridad bajo demanda | sauvegarde à la demande | backup on demand | kopia zapasowa na żądanie | backup sob demanda | bản sao lưu theo yêu cầu | isteğe bağlı yedek | резервная копия по запросу | オンデマンドバックアップ | 按需备份 | 隨選備份 | 주문형 백업 |
| enhanced backup | enhanced backup | erweitertes Backup | copia de seguridad mejorada | sauvegarde améliorée | backup avanzato | rozszerzona kopia zapasowa | backup aprimorado | bản sao lưu nâng cao | gelişmiş yedek | расширенная резервная копия | 拡張バックアップ | 增强型备份 | 強化型備份 | 향상된 백업 |
| point-in-time recovery | pemulihan point-in-time | Point-in-Time-Wiederherstellung | recuperación a un momento dado | récupération à un instant précis | recupero point-in-time | przywracanie do punktu w czasie | recuperação pontual | khôi phục về một thời điểm | belirli bir ana geri dönüş | восстановление на момент времени | ポイントインタイムリカバリ | 时间点恢复 | 時間點復原 | 시점 복구 |
| restore | memulihkan | wiederherstellen | restaurar | restaurer | ripristinare | przywrócić | restaurar | khôi phục | geri yüklemek | восстановить | 復元 | 还原 | 還原 | 복원 |
| restore drill | latihan pemulihan | Wiederherstellungsübung | simulacro de restauración | exercice de restauration | prova di ripristino | próbne przywracanie | teste de restauração | diễn tập khôi phục | geri yükleme tatbikatı | проверочное восстановление | 復元訓練 | 还原演练 | 還原演練 | 복원 훈련 |
| retention | masa simpan | Aufbewahrungsdauer | retención | durée de conservation | conservazione | okres przechowywania | retenção | thời gian lưu giữ | saklama süresi | срок хранения | 保持期間 | 保留时间 | 保留期限 | 보관 기간 |
| snapshot schedule | jadwal snapshot | Snapshot-Zeitplan | programación de snapshots | planification de snapshots | pianificazione degli snapshot | harmonogram snapshotów | agendamento de snapshots | lịch chụp snapshot | anlık görüntü zamanlaması | расписание снапшотов | スナップショットスケジュール | 快照计划 | 快照排程 | 스냅샷 일정 |
| deletion protection | proteksi penghapusan | Löschschutz | protección contra eliminación | protection contre la suppression | protezione dall’eliminazione | ochrona przed usunięciem | proteção contra exclusão | bảo vệ chống xóa | silme koruması | защита от удаления | 削除保護 | 删除保护 | 刪除保護 | 삭제 방지 |
| database flag, flag (a setting of the database server, not of a command) | flag database | Datenbank-Flag | marca de base de datos | option de base de données | flag di database | flaga bazy danych | flag de banco de dados | cờ cấu hình cơ sở dữ liệu | veritabanı bayrağı | флаг базы данных | データベースフラグ | 数据库标志 | 資料庫旗標 | 데이터베이스 플래그 |
| read replica | read replica | Lesereplikat | réplica de lectura | réplica en lecture | replica di lettura | replika do odczytu | réplica de leitura | bản sao chỉ đọc | okuma replikası | реплика для чтения | リードレプリカ | 只读副本 | 唯讀副本 | 읽기 복제본 |
| cluster | cluster | Cluster | clúster | cluster | cluster | klaster | cluster | cluster | küme | кластер | クラスタ | 集群 | 叢集 | 클러스터 |
