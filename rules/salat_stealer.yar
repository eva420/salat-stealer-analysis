// SPDX-License-Identifier: CC0-1.0
rule SalatStealer_key_and_markers
{
    meta:
        description = "Salat Stealer: embedded ChaCha20-Poly1305 key and runtime strings"
        author      = "eva420"
        tlp         = "CLEAR"
        reference   = "https://github.com/eva420/salat-stealer-analysis"
    strings:
        // 32-byte ChaCha20-Poly1305 key, reused for the embedded + update payloads
        $key = { f2 22 22 79 25 25 3d 5b 82 7a 36 34 44 72 8c 66
                 7e 3f de ff 5a 12 25 56 cd 89 35 89 31 54 c1 ba }
        $s1 = "LOG SENT!" ascii
        $s2 = "/sa1at/" ascii
        $s3 = "Staem.exe" ascii wide
    condition:
        $key or 2 of ($s*)
}
