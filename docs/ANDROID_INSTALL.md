# Instalação no Android

Requer Android 10 (API 29) ou superior. Arquiteturas: arm64-v8a, armeabi-v7a e x86_64.

## Instalar o APK

1. Copie `NEXUS-VPN_1.0.0_android-debug.apk` (testes) ou o APK de release para o celular.
2. Abra o arquivo. O Android pedirá para permitir "instalar apps desconhecidos" pelo
   aplicativo usado (Arquivos, navegador). Em celulares Xiaomi/Redmi, toque em **Instalar**
   na tela de verificação do MIUI/HyperOS.
3. Abra o **NEXUS VPN**, permita as notificações, informe servidor, e-mail e senha e toque
   em **Entrar**.
4. O Android mostra "Solicitação de conexão" da VPN: toque em **OK**. Um ícone de chave
   aparece na barra de status e uma notificação fixa mostra o estado ("Conectado · 2 online").

Pelo computador, com depuração USB:

```powershell
adb install -r NEXUS-VPN_1.0.0_android-debug.apk
```

## Manter sempre conectado

- **Configurações do Android → Rede e Internet → VPN → NEXUS VPN (engrenagem) → VPN sempre ativa.**
  (o app tem atalho em Ajustes → "Abrir configurações de VPN do Android").
- Em Ajustes do app, mantenha **Reconectar automaticamente** ligado: após reiniciar o
  celular ou atualizar o app, a VPN volta sozinha.
- Em aparelhos com economia de bateria agressiva (Xiaomi, Samsung), defina a bateria do
  NEXUS VPN como **Sem restrições**.

Só uma VPN pode estar ativa no Android: ligar outra VPN desliga o NEXUS (aparece um aviso).

## O que passa pela VPN

Somente as sub-redes das suas redes NEXUS (ex.: `10.10.0.0/24`). Internet, apps e DNS
comuns seguem pela rede normal; nomes `.nexus` são respondidos pelo próprio app.

## Compilar

Requisitos: Go 1.27+, Android SDK com NDK (r28), JDK 17.

```powershell
cd caminho\para\nexus-vpn
powershell -ExecutionPolicy Bypass -File scripts\build-android-core.ps1   # gera app\libs\nexuscore.aar
cd clients\android
.\gradlew.bat assembleDebug        # app\build\outputs\apk\debug\app-debug.apk
```

### APK de release assinado

A chave fica **fora do repositório**. Crie uma vez:

```powershell
New-Item -ItemType Directory -Force "$env:USERPROFILE\.nexusvpn"
& "C:\Program Files\Java\jdk-17.0.19\bin\keytool.exe" -genkeypair -v -keystore "$env:USERPROFILE\.nexusvpn\nexus-release.jks" -alias nexus -keyalg RSA -keysize 4096 -validity 10000
```

Depois crie `%USERPROFILE%\.nexusvpn\keystore.properties` (só no seu computador):

```properties
storeFile=C:/Users/SEU_USUARIO/.nexusvpn/nexus-release.jks
storePassword=<a senha que você escolheu>
keyAlias=nexus
keyPassword=<a senha da chave>
```

E compile: `.\gradlew.bat assembleRelease` (ou `bundleRelease` para a Play Store).
Guarde o `.jks` e as senhas em local seguro: sem eles não é possível publicar atualizações.

### Publicação futura na Google Play

- Use `bundleRelease` (.aab) e ative a Assinatura de apps do Google Play.
- Declare o uso de `VpnService` no formulário de política ("VPN como funcionalidade
  principal") e a permissão de serviço em primeiro plano `systemExempted`.
- Publique uma política de privacidade explicando que o servidor conhece apenas chaves
  públicas, IPs virtuais e endereços de conexão, e que o tráfego é cifrado ponta a ponta.
