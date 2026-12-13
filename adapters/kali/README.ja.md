# Kali ローカルラボアダプター

既定では実行を無効にします。隔離されたローカルラボの明示的なプライベート IPv4 範囲のみ許可してください。既存の .env とデータベースボリュームを保持してください。configure.py はローカルトークンとツール定義を作成し、register.py はローカル SWARM に登録します。README.md の手順で実際のラボ範囲を指定してください。対象は単一 IP の TCP ポート 1〜32 個のサービス探索です。この範囲制限は SWARM の他のツールには適用されません。トークン、生成した定義、データベースバックアップを保護してください。Ubuntu ホストで Docker ビルドと実際の統合検証が必要です。

[English setup and protocol / comandos](README.md)

## NetExec

NetExec の SMB ホスト情報と共有列挙ツールを追加しました。configure.py を再実行し、認証が必要なら credentials.py でローカル資格情報プロファイルを作成します。Kali を再ビルド・再作成して register.py を実行してください。パスワードをチャットに入力しないでください。既存ツール設定は保持します。リモートコマンド実行と資格情報ダンプは提供しません。

## Tool bundle

SMBClient、RPCClient、ldapsearch、OpenSSL、cURL を追加しました。許可範囲の単一 IP に対し、匿名共有一覧、srvinfo、LDAP RootDSE、TLS 証明書、HTTP HEAD を提供します。configure.py、Kali の再ビルド、register.py の順で更新してください。匿名アクセス拒否は正常な結果の場合があります。
