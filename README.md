# 2LabVnc

> **Windows only. Minimum version: Windows 7.** Installers are available for x86
> and x64. Linux and macOS builds are unavailable.

2LabVnc is an independent GPLv2 fork of **TightVNC 2.x for Windows**, based on
TightVNC 2.8.90. It retains the Server and Viewer and adds mandatory,
authenticated AES-256-GCM encryption for the RFB session after the handshake.
2LabVnc is maintained by 2lab snc and is unaffiliated with GlavSoft LLC.

## No warranty and limitation of liability

2LabVnc is provided **"AS IS"**, without warranty of any kind, express or
implied, to the extent permitted by applicable law. Except where required by
applicable law or agreed in writing, the copyright holders and contributors
are not liable for damages arising from use of, or inability to use, the software.
See sections 11 and 12 of the [GNU GPLv2 license](LICENSE).

## Features

- Mandatory Tight RFB tunnel (`CNSG/AESGCM03`) for every 2LabVnc Server session
- Viewer compatibility with classic TightVNC and standard VNC authentication
- The Viewer fits oversized desktops on connection, sizes the initial window to the scaled image, and honors zoom settings saved in `.vnc` profiles
- Pinned SHA-256 server fingerprint checked before any password proof is sent
- Two separate passwords for full control and view-only access, with one Viewer prompt
- AES-256-GCM with separate keys and nonce sequences in each direction
- Ephemeral ECDH P-256 key exchange and PBKDF2-HMAC-SHA-256 password derivation
- Mutual handshake authentication and authenticated channel activation
- Windows DPAPI protection for credentials stored by the Server
- MSI installer with Server, Viewer, or both
- Windows Firewall option for the Server, plus a notification area icon and Start menu shortcuts

## Requirements

- Microsoft Windows 7 or later, x86 or x64
- Administrator rights to install the Server, register the service, and add the firewall rule
- 2LabVnc on both ends for encrypted sessions

Windows 7 is the configured minimum. Compatibility on a clean Windows 7 VM
still needs verification.

## Quick start

1. Download the x64 or x86 MSI from [the latest GitHub release](https://github.com/conzicast/2LabVnc/releases/latest).
2. Install **2LabVnc Server** on the computer you want to control.
3. Set two different passwords of at least 16 characters each, one for full
   control and one for view-only access. Allow incoming
   connections on the configured TCP port, which defaults to `5900`.
4. Install **2LabVnc Viewer** on the computer you will use to connect.
5. Copy the Server fingerprint at the end of service setup or from
   **Fingerprint...** in Server settings.
   Give Viewer users the fingerprint through a trusted channel.
6. Connect to the Server, compare the fingerprint shown by the Viewer, and
   confirm it before entering the password for the role you need. The Viewer
   remembers the verified fingerprint for subsequent direct connections and
   requires explicit verification when the fingerprint changes.
   The Viewer shows an **Encryption enabled** notice for two seconds after
   the first remote image arrives. The Server can hide the notice.

The Viewer can also connect to classic TightVNC and compatible RFB servers
using legacy authentication. It displays **not encrypted** for two seconds
when the first remote image arrives. An address with a saved 2LabVnc
fingerprint still requires the encrypted protocol.

When upgrading from a version before 1.2.0, update both the Server and Viewer.
Set a fresh pair of role passwords, then obtain the fingerprint from the
updated Server. Plan the upgrade with local access to the Server.

See the [installation guide](docs/INSTALLATION.md) and
[encryption guide](docs/ENCRYPTION.md) for setup, troubleshooting, and
protocol details.

## Build

The main solution is `tightvnc2017.sln`. The verified build uses Visual Studio
2022 Build Tools, the MSVC `v143` toolset, and the Windows 10 SDK with
`_WIN32_WINNT=0x0601`. The x86 and x64 MSI packages use WiX Toolset 3.14.1.

Run `.\branding\generate-icons.ps1` on Windows to regenerate the 2L icons
for the Viewer, Server, notification area, and MSI shortcuts. Each Windows
icon contains nine sizes from 16 to 256 pixels.

Build the x64 configuration with PowerShell:

```powershell
msbuild .\tightvnc2017.sln /m /t:Build `
  /p:Configuration=Release /p:Platform=x64 `
  /p:PlatformToolset=v143 /p:WindowsTargetPlatformVersion=10.0
```

## License and attribution

2LabVnc is distributed under the GNU General Public License v2. The original
TightVNC copyright and attribution notices are retained.
See [LICENSE](LICENSE) and [NOTICE.md](NOTICE.md).

[2Lab website](https://www.2lab.it/)
