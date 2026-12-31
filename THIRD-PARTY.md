# Work of others

a4sx is under the Apache License 2.0 ([LICENSE](LICENSE)). These parts come from others and keep their own terms. The texts of the licences are at the end. Names and logos of other products belong to their owners.

## In this repository

| What | Where | Licence |
|---|---|---|
| [Wails](https://wails.io) v3.1.0, the window library of the desktop app, with two changed lines ([which](ipcproxy-go/ui-spike/third_party/wails-v3/PATCH-NOTES.md)) | `ipcproxy-go/ui-spike/third_party/wails-v3/` | MIT, © 2018-Present Lea Anthony ([text](ipcproxy-go/ui-spike/third_party/wails-v3/LICENSE)) |
| in Wails: WebView2 loader | `…/wails-v3/internal/webview2/webviewloader/` | ISC, © 2020 John Chadwick, © 2022 Wails Project Developers ([text](ipcproxy-go/ui-spike/third_party/wails-v3/internal/webview2/webviewloader/LICENSE)) |
| in Wails: WebView2 bindings, from [go-webview2](https://github.com/jchv/go-webview2) | `…/wails-v3/internal/webview2/` | MIT, © 2020 John Chadwick, some portions © 2017 Serge Zaitsev |
| in Wails: file dialogs for Windows | `…/wails-v3/internal/go-common-file-dialog/` | MIT, © 2019 Harry Phillips ([text](ipcproxy-go/ui-spike/third_party/wails-v3/internal/go-common-file-dialog/LICENSE)) |
| in Wails: [ringqueue](https://github.com/erikdubbelboer/ringqueue) | `…/wails-v3/internal/assetserver/ringqueue.go` | MIT, © 2015 Erik Dubbelboer (text in the file) |
| in Wails: GUIDs, from [go-ole](https://github.com/go-ole/go-ole) | `…/wails-v3/pkg/w32/guid.go`, `…/internal/webview2/pkg/edge/guid.go`, `…/internal/webview2/pkg/webview2/com.go` | MIT, © 2013-2017 Yasuhiro Matsumoto |
| in Wails: clipboard for Windows, from [clipboard](https://github.com/atotto/clipboard) | `…/wails-v3/pkg/w32/clipboard.go` | BSD-3-Clause, © 2013 Ato Araki |
| in Wails: parts of the tray icon for Linux, from [systray](https://github.com/fyne-io/systray) | `…/wails-v3/pkg/application/systemtray_linux.go` | Apache-2.0 |
| in Wails: menu roles, after [Electron](https://github.com/electron/electron) | `…/wails-v3/pkg/application/roles.go` | MIT, © 2013-2020 GitHub Inc. |
| in Wails: search on the documentation page, [Lunr](https://lunrjs.com) | `…/wails-v3/internal/runtime/desktop/@wailsio/runtime/docs/assets/main.js` | MIT, © 2020 Oliver Nightingale |
| Icons of Antigravity, Claude, Cursor, Grok, OpenAI and OpenCode, from [Lobe Icons](https://github.com/lobehub/lobe-icons) 1.107.0. Only used to name the program | `ipcproxy-go/ui-spike/assets/icons/` | MIT, © 2023 LobeHub |
| English word list of [BIP 39](https://github.com/bitcoin/bips/blob/master/bip-0039/english.txt) | `cli/ipc_proxy.py` (`HC_BIP39`) | MIT, © 2013-2016 Pavol Rusnak (text in [NOTICE](NOTICE)) |
| Tables for Unicode normalization, made from the Unicode Character Database 14.0.0 | `ipcproxy-go/internal/attachcmd/nfc_table.go` | Unicode-3.0, © Unicode, Inc. |
| Part of the API description of [OpenCode](https://github.com/anomalyco/opencode) 2.6.7, for a test | `ipcproxy-go/internal/proxy/testdata/opencode-v2.6.7-openapi-excerpt.json` | MIT, © 2025 opencode |

The repository holds no fonts; the app uses those of your system.

## Fetched by a build and part of the finished programs

| What | In | Licence |
|---|---|---|
| Go's standard library, `golang.org/x/sys` | Go programs and app | BSD-3-Clause, © 2009 The Go Authors |
| [purego](https://github.com/ebitengine/purego) | app for macOS and Linux | Apache-2.0 |
| [go-ole](https://github.com/go-ole/go-ole) | app for Windows | MIT, © 2013-2017 Yasuhiro Matsumoto |
| [dbus](https://github.com/godbus/dbus) | app for Linux | BSD-2-Clause, © 2013 Georg Reinke, Google |
| Python, OpenSSL, PyInstaller's start program | ready-to-run programs made from the Python files | each its own; `tools/build_binary.py` puts the texts into the `NOTICE` of the program |

The Python packages in `sdk/` and `mcp/` and the VS Code extension contain no code of others. What they need is installed next to them.

## Licence texts

### MIT License

It applies with the copyright line of each part named above.

```
Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

### ISC License

```
Permission to use, copy, modify, and/or distribute this software for any
purpose with or without fee is hereby granted, provided that the above
copyright notice and this permission notice appear in all copies.

THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES WITH
REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF MERCHANTABILITY
AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY SPECIAL, DIRECT,
INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES WHATSOEVER RESULTING FROM
LOSS OF USE, DATA OR PROFITS, WHETHER IN AN ACTION OF CONTRACT, NEGLIGENCE OR
OTHER TORTIOUS ACTION, ARISING OUT OF OR IN CONNECTION WITH THE USE OR
PERFORMANCE OF THIS SOFTWARE.
```

### BSD 3-Clause License

"Google LLC" is the name in the text of the Go Authors; for the clipboard code it is the name of its author.

```
Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are
met:

   * Redistributions of source code must retain the above copyright
notice, this list of conditions and the following disclaimer.
   * Redistributions in binary form must reproduce the above
copyright notice, this list of conditions and the following disclaimer
in the documentation and/or other materials provided with the
distribution.
   * Neither the name of Google LLC nor the names of its
contributors may be used to endorse or promote products derived from
this software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
"AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR
A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
OWNER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT
LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
```

### BSD 2-Clause License

```
Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions
are met:

1. Redistributions of source code must retain the above copyright notice,
this list of conditions and the following disclaimer.

2. Redistributions in binary form must reproduce the above copyright
notice, this list of conditions and the following disclaimer in the
documentation and/or other materials provided with the distribution.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
"AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR
A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED
TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR
PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF
LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING
NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
```

### Unicode License v3

```
UNICODE LICENSE V3

COPYRIGHT AND PERMISSION NOTICE

Copyright © 2016-2025 Unicode, Inc.

NOTICE TO USER: Carefully read the following legal agreement. BY
DOWNLOADING, INSTALLING, COPYING OR OTHERWISE USING DATA FILES, AND/OR
SOFTWARE, YOU UNEQUIVOCALLY ACCEPT, AND AGREE TO BE BOUND BY, ALL OF THE
TERMS AND CONDITIONS OF THIS AGREEMENT. IF YOU DO NOT AGREE, DO NOT
DOWNLOAD, INSTALL, COPY, DISTRIBUTE OR USE THE DATA FILES OR SOFTWARE.

Permission is hereby granted, free of charge, to any person obtaining a
copy of data files and any associated documentation (the "Data Files") or
software and any associated documentation (the "Software") to deal in the
Data Files or Software without restriction, including without limitation
the rights to use, copy, modify, merge, publish, distribute, and/or sell
copies of the Data Files or Software, and to permit persons to whom the
Data Files or Software are furnished to do so, provided that either (a)
this copyright and permission notice appear with all copies of the Data
Files or Software, or (b) this copyright and permission notice appear in
associated Documentation.

THE DATA FILES AND SOFTWARE ARE PROVIDED "AS IS", WITHOUT WARRANTY OF ANY
KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT OF
THIRD PARTY RIGHTS.

IN NO EVENT SHALL THE COPYRIGHT HOLDER OR HOLDERS INCLUDED IN THIS NOTICE
BE LIABLE FOR ANY CLAIM, OR ANY SPECIAL INDIRECT OR CONSEQUENTIAL DAMAGES,
OR ANY DAMAGES WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS,
WHETHER IN AN ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION,
ARISING OUT OF OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THE DATA
FILES OR SOFTWARE.

Except as contained in this notice, the name of a copyright holder shall
not be used in advertising or otherwise to promote the sale, use or other
dealings in these Data Files or Software without prior written
authorization of the copyright holder.

SPDX-License-Identifier: Unicode-3.0
```

### Apache License 2.0

See [LICENSE](LICENSE).
