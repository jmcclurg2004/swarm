# Kali 로컬 실험실 어댑터

실행은 기본적으로 비활성화됩니다. 격리된 로컬 실험실의 명시적 사설 IPv4 범위만 허용하세요. 기존 .env와 데이터베이스 볼륨을 유지하세요. configure.py는 로컬 토큰과 도구 정의를 생성하고 register.py는 로컬 SWARM에 도구를 등록합니다. README.md의 명령에서 실제 실험실 범위를 지정하세요. 기능은 단일 IP의 TCP 포트 1~32개에 대한 서비스 탐색뿐입니다. 이 범위 제한은 SWARM의 다른 도구에는 적용되지 않습니다. 토큰, 생성된 도구 정의와 데이터베이스 백업을 보호하세요. Docker 빌드와 실제 연결 검증은 Ubuntu 호스트에서 필요합니다.

[English setup and protocol / comandos](README.md)

## NetExec

NetExec SMB 호스트 정보 및 공유 열거 도구를 추가했습니다. configure.py를 다시 실행하고 필요하면 credentials.py로 로컬 계정 프로필을 만든 뒤 Kali를 재빌드/재생성하고 register.py를 실행하세요. 비밀번호는 채팅에 입력하지 마세요. 기존 도구 설정은 유지됩니다. 원격 명령 실행과 자격 증명 덤프는 지원하지 않습니다.

## Tool bundle

도구 묶음에 SMBClient, RPCClient, ldapsearch, OpenSSL, cURL을 추가했습니다. 범위 내 단일 IP의 익명 공유 목록, srvinfo, LDAP RootDSE, TLS 인증서, HTTP HEAD를 제공합니다. configure.py 실행 후 Kali를 재빌드하고 register.py로 새 도구를 등록하세요. 익명 접근 거부는 정상적인 결과일 수 있습니다.

## Extended discovery and analysis

확장 패키지와 검색/분석 작업을 추가했습니다. Certipy DC 검색, Impacket RPC 열거, Hashcat 형식 식별, WinRM 엔드포인트 확인, 고정 Metasploit SMB 검색을 제공합니다. BloodHound와 Responder는 가져온 파일 요약만 지원하고 Mimikatz는 Windows 리소스 목록만 제공합니다. BloodHound 서버, Responder 리스너, Windows 실행, 암호 해독은 자동 구성하지 않습니다. README.md의 제한과 업데이트 명령을 확인하세요.
