# Adaptador Kali para laboratorio local

La ejecución está desactivada por defecto. Permita únicamente un rango IPv4 privado explícito del laboratorio local aislado. Conserve .env y los volúmenes de la base de datos. configure.py genera el token y la definición local; register.py registra la herramienta en SWARM local. Use las instrucciones de README.md con su rango real. Solo permite descubrir servicios en 1–32 puertos TCP de una IP. El límite de alcance no restringe otras herramientas de SWARM. Proteja el token, la definición generada y las copias de la base de datos. Debe verificar la compilación Docker y la integración real en Ubuntu.

[English setup and protocol / comandos](README.md)

## NetExec

Se añaden herramientas NetExec de información SMB y enumeración de recursos compartidos. Ejecute configure.py, cree un perfil local con credentials.py si necesita autenticación, reconstruya y recree Kali y ejecute register.py. No escriba contraseñas en el chat. Se conservan los ajustes existentes. No se exponen ejecución remota ni extracción de credenciales.

## Tool bundle

El conjunto añade SMBClient, RPCClient, ldapsearch, OpenSSL y cURL: recursos compartidos anónimos, srvinfo, LDAP RootDSE, certificados TLS y HTTP HEAD para una IP permitida. Ejecute configure.py, reconstruya Kali y ejecute register.py. La denegación del acceso anónimo puede ser un resultado normal.

## Extended discovery and analysis

Se añaden paquetes y operaciones de descubrimiento/análisis: Certipy en el DC, enumeración RPC con Impacket, identificación Hashcat, comprobación WinRM y un escáner SMB fijo de Metasploit. BloodHound y Responder resumen archivos importados; Mimikatz solo inventaría recursos Windows. No se configuran automáticamente servidores, listeners, ejecución Windows ni cracking. Consulte límites y actualización en README.md.
