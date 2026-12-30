# Third-Party Notices

This distribution bundles unmodified prebuilt x86_64 Windows DLL binaries from the following upstream open-source projects.

## 1. DXVK

- **Version:** `v3.2.1`
- **Source Release:** https://github.com/doitsujin/dxvk/releases/tag/v3.2.1
- **Bundled Binaries:** `lib/dxvk/d3d11.dll`, `lib/dxvk/dxgi.dll`, `lib/dxvk/d3d10core.dll`, `lib/dxvk/d3d9.dll`
- **License:** zlib License

```text
Copyright (c) 2017 Philip Rebohle
Copyright (c) 2019 Joshua Ashton

This software is provided 'as-is', without any express or implied
warranty. In no event will the authors be held liable for any damages
arising from the use of this software.

Permission is granted to anyone to use this software for any purpose,
including commercial applications, and to alter it and redistribute it
freely, subject to the following restrictions:

1. The origin of this software must not be misrepresented; you must not
   claim that you wrote the original software. If you use this software
   in a product, an acknowledgment in the product documentation would be
   appreciated but is not required.
2. Altered source versions must be plainly marked as such, and must not be
   misrepresented as being the original software.
3. This notice may not be removed or altered from any source distribution.
```

## 2. vkd3d-proton

- **Version:** `v3.2`
- **Source Release:** https://github.com/HansKristian-Work/vkd3d-proton/releases/tag/v3.2
- **Bundled Binaries:** `lib/vkd3d-proton/d3d12.dll`, `lib/vkd3d-proton/d3d12core.dll`
- **License:** GNU Lesser General Public License v2.1 (LGPL-2.1)

These DLLs are distributed in unmodified binary form as dynamically loaded sidecar libraries inside `lib/vkd3d-proton/` and can be replaced directly by the user (or disabled/overridden via `WIN64_VKD3D_DIR`).

### LGPL-2.1 §6(b) Written Source Offer

In accordance with Section 6(b) of the GNU Lesser General Public License, Version 2.1, the corresponding machine-readable source code for `vkd3d-proton v3.2` (as distributed in this release) is available from the official upstream release URL above, and upon written request via the project's public issue tracker for a period of at least **3 years** from the date of distribution, for a charge no more than the cost of performing such source distribution.

### Summary of GNU Lesser General Public License v2.1

```text
This library is free software; you can redistribute it and/or
modify it under the terms of the GNU Lesser General Public
License as published by the Free Software Foundation; either
version 2.1 of the License, or (at your option) any later version.

This library is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
Lesser General Public License for more details.

You should have received a copy of the GNU Lesser General Public
License along with this library; if not, write to the Free Software
Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA  02110-1301  USA
```

Full text of LGPL-2.1: https://www.gnu.org/licenses/old-licenses/lgpl-2.1.txt
