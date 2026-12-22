#!/usr/bin/env python3
"""生成 src/internal/net/cert/testdata/negative_chains.pem：证书校验反例（自造的小 CA，私钥不保存）。

用法：python3 tools/gen_negative_chains.py   （需要 OpenSSL 3.4 以上，用到 x509 的 -not_before / -not_after）
每段以 "# <名字>" 开头，后面是 PEM，叶子在前、根在最后。测试固定在 2026-12-22 校验，数据不会过期，平时不用重跑。
"""
import pathlib
import subprocess
import tempfile

OUT = pathlib.Path(__file__).resolve().parent.parent / "src/internal/net/cert/testdata/negative_chains.pem"
VALID = ("20260101000000Z", "20270101000000Z")
CA = "basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign"
LEAF = "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:proxy.example"
SERVER = "extendedKeyUsage=serverAuth"


def run(*args: str, stdin: bytes = b"") -> bytes:
    p = subprocess.run(["openssl", *args], input=stdin, capture_output=True)
    if p.returncode:
        raise RuntimeError(f"{args}: {p.stderr.decode()}")
    return p.stdout


class Issuer:
    """一张证书和它的私钥。"""

    def __init__(self, tmp, name, ext, issuer=None, valid=VALID, key=("EC", "ec_paramgen_curve:P-256"), md="sha256"):
        self.dir = pathlib.Path(tempfile.mkdtemp(dir=tmp))
        self.key, self.pem_path = self.dir / "key", self.dir / "pem"
        run("genpkey", "-algorithm", key[0], "-pkeyopt", key[1], "-out", str(self.key))
        run("req", "-new", "-key", str(self.key), "-subj", f"/CN={name}", "-out", str(self.dir / "csr"))
        (self.dir / "ext").write_text(ext + "\n")
        signer = ["-CA", str(issuer.pem_path), "-CAkey", str(issuer.key)] if issuer else ["-signkey", str(self.key)]
        run("x509", "-req", "-in", str(self.dir / "csr"), *signer, f"-{md}", "-extfile", str(self.dir / "ext"),
            "-not_before", valid[0], "-not_after", valid[1], "-out", str(self.pem_path))
        self.pem = run("x509", "-in", str(self.pem_path)).decode()


def main() -> None:
    chains = {}
    with tempfile.TemporaryDirectory() as tmp:
        def cert(*a, **k):
            return Issuer(tmp, *a, **k)

        root = cert("Test Root", CA)
        inter = cert("Test Intermediate", CA, root)

        def leaf(ext=LEAF, issuer=inter, **k):
            return cert("proxy.example", ext, issuer, **k)

        rsa = ("RSA", "rsa_keygen_bits:2048")
        rsa_root = cert("Test RSA Root", CA, key=rsa)
        rsa_inter = cert("Test RSA Intermediate", CA, rsa_root, key=rsa)
        past, future = ("20250101000000Z", "20260601000000Z"), ("20270201000000Z", "20270601000000Z")

        chains["good"] = [leaf(), inter, root]
        chains["good_rsa"] = [leaf(issuer=rsa_inter, key=rsa), rsa_inter, rsa_root]
        chains["good_ip"] = [leaf(LEAF.replace("DNS:proxy.example", "IP:192.0.2.1")), inter, root]
        chains["expired_leaf"] = [leaf(valid=past), inter, root]
        old = cert("Old Intermediate", CA, root, valid=past)
        chains["expired_intermediate"] = [leaf(issuer=old), old, root]
        chains["not_yet_valid_leaf"] = [leaf(valid=future), inter, root]
        for name, rule in (("permitted", "permitted;DNS:allowed.example"), ("excluded", "excluded;DNS:proxy.example")):
            limited = cert(f"Limited {name}", f"{CA}\nnameConstraints=critical,{rule}", root)
            chains[f"name_constraints_{name}"] = [leaf(issuer=limited), limited, root]
        ok = cert("Limited ok", f"{CA}\nnameConstraints=critical,permitted;DNS:proxy.example", root)
        chains["name_constraints_satisfied"] = [leaf(issuer=ok), ok, root]
        chains["client_auth_leaf"] = [leaf(LEAF.replace("serverAuth", "clientAuth")), inter, root]
        client = cert("Client Intermediate", f"{CA}\nextendedKeyUsage=clientAuth", root)
        chains["client_auth_intermediate"] = [leaf(issuer=client), client, root]
        short = cert("Path Length 0", CA.replace("CA:TRUE", "CA:TRUE,pathlen:0"), root)
        sub = cert("Below Path Length 0", CA, short)
        chains["path_length_exceeded"] = [leaf(issuer=sub), sub, short, root]
        chains["path_length_satisfied"] = [leaf(issuer=short), short, root]
        chains["sha1_rsa_leaf"] = [leaf(issuer=rsa_inter, md="sha1"), rsa_inter, rsa_root]
        chains["sha1_ecdsa_leaf"] = [leaf(md="sha1"), inter, root]
        weak = cert("SHA-1 Intermediate", CA, rsa_root, key=rsa, md="sha1")
        chains["sha1_intermediate"] = [leaf(issuer=weak), weak, rsa_root]
        small = cert("RSA-1024 Intermediate", CA, root, key=("RSA", "rsa_keygen_bits:1024"))
        chains["rsa1024_intermediate"] = [leaf(issuer=small), small, root]
        tiny = cert("RSA-768 Intermediate", CA, root, key=("RSA", "rsa_keygen_bits:768"))
        chains["rsa768_intermediate"] = [leaf(issuer=tiny), tiny, root]
        not_ca = cert("Not a CA", CA.replace("CA:TRUE", "CA:FALSE").replace("keyCertSign,cRLSign", "digitalSignature"), root)
        chains["intermediate_not_ca"] = [leaf(issuer=not_ca), not_ca, root]
        chains["unknown_critical_extension"] = [leaf(f"{LEAF}\n1.3.6.1.4.1.55555.1=critical,DER:0500"), inter, root]
        chains["common_name_only"] = [leaf(LEAF.replace("\nsubjectAltName=DNS:proxy.example", "")), inter, root]
        chains["missing_intermediate"] = [leaf(), root]
        impostor = cert("Test Intermediate", CA, root)
        chains["wrong_issuer_key"] = [leaf(issuer=impostor), inter, root]
        OUT.write_text("".join(f"# {name}\n" + "".join(c.pem for c in chain) for name, chain in chains.items()))
    print(len(chains), "chains,", OUT.stat().st_size, "bytes")


if __name__ == "__main__":
    main()
