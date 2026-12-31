#!/usr/bin/env python3
"""汇总随内核二进制分发的第三方 Rust 依赖的许可证，写入 THIRD_PARTY_LICENSES.txt。

用法：python3 scripts/third_party_licenses.py [--check]
依赖变动后重新运行；--check 只比较、不写文件，过期时退出码为 1。
只读本机的 cargo 缓存，不联网；提示缺包时先运行 cargo fetch --locked。
"""
import json
import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUTPUT = os.path.join(ROOT, "THIRD_PARTY_LICENSES.txt")
TARGETS = [
    "aarch64-linux-android",
    "armv7-linux-androideabi",
    "x86_64-pc-windows-msvc",
    "x86_64-unknown-linux-gnu",
    "aarch64-unknown-linux-gnu",
]
OWN = {"meowx-core", "meow-ts-control"}
LICENSE_FILE = re.compile(r"(?i)^(un)?(licen[sc]e|copying|notice|copyright)")
SKIP_DIRS = {"target", "tests", "test", "benches", "examples", "fuzz", ".git"}

MIT = """Permission is hereby granted, free of charge, to any person obtaining a copy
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
SOFTWARE."""

BSD3 = """Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

1. Redistributions of source code must retain the above copyright notice, this
   list of conditions and the following disclaimer.

2. Redistributions in binary form must reproduce the above copyright notice,
   this list of conditions and the following disclaimer in the documentation
   and/or other materials provided with the distribution.

3. Neither the name of the copyright holder nor the names of its contributors
   may be used to endorse or promote products derived from this software
   without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE
FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY,
OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE."""

# 包里没有附许可证文件，也不能选 Apache-2.0 的：版权行取自它的源码文件头或作者栏。
FALLBACK = {
    "alloc-stdlib": "Copyright (c) 2016 Dropbox, Inc.\nAll rights reserved.\n\n" + BSD3,
    "bech32": "Copyright (c) 2017 Clark Moody\n\n" + MIT,
    "boringtun": "Copyright (c) 2019 Cloudflare, Inc. All rights reserved.\n\n" + BSD3,
    "cookie-factory": "Copyright (c) Geoffroy Couprie, Pierre Chifflier\n\n" + MIT,
    "qrcodegen": "Copyright (c) Project Nayuki.\nhttps://www.nayuki.io/page/qr-code-generator-library\n\n" + MIT,
}


def shipped_packages():
    found = {}
    for target in TARGETS:
        meta = json.loads(subprocess.check_output(
            ["cargo", "metadata", "--offline", "--locked", "--format-version", "1",
             "--filter-platform", target] + (["--features", "gateway"] if target.endswith("linux-gnu") else []), cwd=ROOT))
        nodes = {n["id"]: n for n in meta["resolve"]["nodes"]}
        packages = {p["id"]: p for p in meta["packages"]}
        todo, seen = [meta["resolve"]["root"]], set()
        while todo:
            current = todo.pop()
            if current in seen:
                continue
            seen.add(current)
            for dep in nodes[current]["deps"]:
                if any(kind["kind"] is None for kind in dep["dep_kinds"]):
                    todo.append(dep["pkg"])
        found.update((i, packages[i]) for i in seen)
    return sorted((p for p in found.values() if p["name"] not in OWN),
                  key=lambda p: (p["name"], p["version"]))


def license_texts(package):
    base = os.path.dirname(package["manifest_path"])
    texts = []
    for folder, dirs, files in os.walk(base):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        inside = os.path.basename(folder).lower() in ("licenses", "license")
        for name in sorted(files):
            if name.endswith((".rs", ".go", ".py", ".toml", ".md5")):
                continue
            if inside or LICENSE_FILE.match(name):
                with open(os.path.join(folder, name), encoding="utf-8", errors="replace") as f:
                    text = f.read().replace("\r\n", "\n").strip()
                if text:
                    texts.append(text)
    if texts:
        return texts
    if package["name"] in FALLBACK:
        return [FALLBACK[package["name"]]]
    if "Apache-2.0" in (package["license"] or ""):
        with open(os.path.join(ROOT, "vendor/netstack-smoltcp/LICENSE-APACHE"), encoding="utf-8") as f:
            return [f.read().strip()]
    sys.exit(f"{package['name']} {package['version']} 没有许可证正文，请在 FALLBACK 里补上")


def render():
    packages = shipped_packages()
    groups = {}
    for package in packages:
        for text in license_texts(package):
            entry = groups.setdefault(re.sub(r"\s+", " ", text), (text, []))
            label = f"{package['name']} {package['version']}"
            if label not in entry[1]:
                entry[1].append(label)
    line = "=" * 78
    out = ["meowX-core-rs 随二进制分发的第三方 Rust 依赖",
           "由 scripts/third_party_licenses.py 生成，不要手改。其余第三方声明见 NOTICE.md。",
           "", f"共 {len(packages)} 个包：", ""]
    out += [f"  {p['name']} {p['version']} — {p['license'] or '见正文'}"
            + (f" — {p['repository']}" if p["repository"] else "") for p in packages]
    for text, users in sorted(groups.values(), key=lambda g: (-len(g[1]), g[1])):
        out += ["", line, "适用于：" + "、".join(users), line, "", text]
    return "\n".join(l.rstrip() for l in "\n".join(out).split("\n")) + "\n"


def main():
    content = render()
    if "--check" in sys.argv[1:]:
        with open(OUTPUT, encoding="utf-8") as f:
            if f.read() != content:
                sys.exit("THIRD_PARTY_LICENSES.txt 过期，请重新运行 scripts/third_party_licenses.py")
        return
    with open(OUTPUT, "w", encoding="utf-8") as f:
        f.write(content)


if __name__ == "__main__":
    main()
