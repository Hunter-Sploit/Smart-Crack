import pytest

from smartcrack.identifiers.hash_identifier import identify_hash


class TestHashIdentifier:
    def test_md5(self):
        candidates = identify_hash("5f4dcc3b5aa765d61d8327deb882cf99")
        assert len(candidates) >= 2
        names = [c.name for c in candidates]
        assert "MD5" in names
        assert "NTLM" in names
        md5 = next(c for c in candidates if c.name == "MD5")
        assert md5.hashcat_mode == 0
        assert md5.john_format == "raw-md5"

    def test_sha1(self):
        candidates = identify_hash("5baa61e4c9b93f3f0682250b6cf8331b7ee68fd8")
        names = [c.name for c in candidates]
        assert "SHA1" in names
        assert "RIPEMD-160" in names
        sha1 = next(c for c in candidates if c.name == "SHA1")
        assert sha1.hashcat_mode == 100

    def test_sha256(self):
        candidates = identify_hash("5e884898da28047151d0e56f8dc62927845f5c520a550de58b9c47af9ad8e217")
        names = [c.name for c in candidates]
        assert "SHA256" in names
        sha256 = next(c for c in candidates if c.name == "SHA256")
        assert sha256.hashcat_mode == 1400

    def test_bcrypt(self):
        candidates = identify_hash("$2b$12$Yzk7dXbKj.0.EKjEpqgvN.8EhY2x3QUBgLhK5E1V0sJl1p7qFRx3u")
        names = [c.name for c in candidates]
        assert "bcrypt" in names
        bcrypt = next(c for c in candidates if c.name == "bcrypt")
        assert bcrypt.hashcat_mode == 3200
        assert bcrypt.confidence > 0.9

    def test_ntlm(self):
        candidates = identify_hash("8846f7eaee8fb117ad06bdd830b7586c")
        names = [c.name for c in candidates]
        assert "MD5" in names
        assert "NTLM" in names

    def test_ntlmv2_uses_complete_netntlmv2_line(self):
        line = (
            "admin::N46iSNekpT:08ca45b7d7ea58ee:"
            "88dcbe4446168966a153a0064958dac6:"
            "5c7830315c7830310000000000000b45c67103d07d7b95acd12ffa11230e0000000052920b85"
            "f78d013c31cdb3b92f5d765c783030"
        )
        candidates = identify_hash(line)
        assert candidates[0].name == "NTLMv2"
        assert candidates[0].hashcat_mode == 5600
        assert candidates[0].john_format == "netntlmv2"
        non_ntlmv2 = identify_hash("a" * 32 + ":" + "b" * 32)
        assert all(candidate.name != "NTLMv2" for candidate in non_ntlmv2)

    def test_mysql(self):
        candidates = identify_hash("*2470C0C06DEE42FD1618BB99005ADCA2EC9D1E19")
        names = [c.name for c in candidates]
        assert "MySQL 4.1/MySQL 5" in names
        mysql = next(c for c in candidates if c.name == "MySQL 4.1/MySQL 5")
        assert mysql.hashcat_mode is None
        assert mysql.john_format == "mysql-sha1"
        bare = identify_hash("2470C0C06DEE42FD1618BB99005ADCA2EC9D1E19")
        assert any(c.hashcat_mode == 300 and c.john_format is None for c in bare)

    def test_salted_md5(self):
        candidates = identify_hash("6a204bd8bce90f2a3a9e90a6e47213f8:abc")
        names = [c.name for c in candidates]
        assert "MD5 with salt (variant unknown)" in names
        assert "vBulletin <3.8.5" in names
        salted = next(c for c in candidates if c.name == "MD5 with salt (variant unknown)")
        assert salted.hashcat_mode is None
        assert candidates[0].name == "vBulletin <3.8.5"

    def test_salted_md5_does_not_infer_a_backend_from_an_unknown_salt(self):
        candidates = identify_hash("6a204bd8bce90f2a3a9e90a6e47213f8:salt")
        salted = next(c for c in candidates if c.name == "MD5 with salt (variant unknown)")
        assert salted.hashcat_mode is None

    def test_ipb_salt_does_not_match_vbulletin(self):
        candidates = identify_hash("6a204bd8bce90f2a3a9e90a6e47213f8:12345")
        names = [candidate.name for candidate in candidates]
        assert "IPB/MyBB" in names
        assert "vBulletin <3.8.5" not in names
        ipb = next(c for c in candidates if c.name == "IPB/MyBB")
        assert ipb.hashcat_mode == 2811
        assert ipb.john_format is None

    def test_sha256_crypt(self):
        candidates = identify_hash("$5$salt$eGSigWJlPyHPltF4wY2i7kcD/dANpwKG7hOPOjYL7B5")
        names = [c.name for c in candidates]
        assert "sha256crypt" in names
        sha256crypt = next(c for c in candidates if c.name == "sha256crypt")
        assert sha256crypt.hashcat_mode == 7400

    def test_oracle(self):
        oracle_s = identify_hash("ac5f1e62d21fd0529428b84d42e8955b04966703:38445748184477378130")
        assert oracle_s[0].name == "Oracle 11g S type"
        assert oracle_s[0].hashcat_mode == 112
        assert oracle_s[0].john_format is None

        oracle_h = identify_hash("7A963A529D2E3229:3682427524")
        assert oracle_h[0].name == "Oracle H type"
        assert oracle_h[0].hashcat_mode == 3100
        assert oracle_h[0].john_format is None

    def test_legacy_oracle_is_not_mapped_to_wrong_hashcat_mode(self):
        candidates = identify_hash("5FDAB69F543563582BA57894FE1C1361FB8ED57B903603F2C52ED1B4D642")
        oracle = next(candidate for candidate in candidates if candidate.name == "Oracle 11g (legacy)")
        assert oracle.hashcat_mode is None
        assert oracle.john_format == "oracle11"

    def test_commands_included(self):
        candidates = identify_hash("5f4dcc3b5aa765d61d8327deb882cf99", "rockyou.txt")
        md5 = next(c for c in candidates if c.name == "MD5")
        assert "hashcat" in md5.commands
        assert "john" in md5.commands
        assert "-m 0" in md5.commands["hashcat"]
        assert "rockyou.txt" in md5.commands["hashcat"]

    def test_unknown_hash(self):
        candidates = identify_hash("not_a_hash_at_all")
        assert candidates == []

    def test_confidence_ordering(self):
        candidates = identify_hash("5f4dcc3b5aa765d61d8327deb882cf99")
        scores = [candidate.confidence for candidate in candidates]
        assert len(set(scores)) > 1
        assert scores == sorted(scores, reverse=True)

    def test_username_hash_format(self):
        candidates = identify_hash("admin:5f4dcc3b5aa765d61d8327deb882cf99")
        names = [c.name for c in candidates]
        assert "MD5" in names
        assert "NTLM" in names
        assert any("extracted from user:hash" in c.notes for c in candidates)
        assert all("admin" not in c.notes for c in candidates)

    def test_shadow_file_format(self):
        line = "root:$6$rounds=5000$usesomesillystri$D4IrlXatmP7rx3v3mqhkRfQu3VcQMgcEiDAFiIgX73QuIxFTO79SRK.nm.FDKEt0WBj6D61MszIDZuvApdqs71:15323:0:99999:7:::"
        candidates = identify_hash(line)
        names = [c.name for c in candidates]
        assert "sha512crypt" in names
        assert any("shadow" in c.notes for c in candidates)

    def test_pwdump_format(self):
        line = "Administrator:500:aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0:::"
        candidates = identify_hash(line)
        names = [c.name for c in candidates]
        assert "NTLM" in names or "MD5" in names
        assert any("pwdump" in c.notes for c in candidates)

    def test_argon2(self):
        line = "$argon2id$v=19$m=65536,t=3,p=4$c29tZXNhbHQ$somehash"
        candidates = identify_hash(line)
        names = [c.name for c in candidates]
        assert "Argon2" in names
        argon2 = next(c for c in candidates if c.name == "Argon2")
        assert argon2.hashcat_mode == 34000
        assert argon2.john_format == "argon2"

    def test_quotes_and_comments_stripping(self):
        line = '"5f4dcc3b5aa765d61d8327deb882cf99"  # this is md5'
        candidates = identify_hash(line)
        names = [c.name for c in candidates]
        assert "MD5" in names

    def test_sha384(self):
        # 96 hex characters
        sha384_hash = "38b060a751ac96384cd9327eb1b1e36a21fdb71114be07434c0cc7bf63f6e1da274edebfe76f65fbd51ad2f14898b95b"
        candidates = identify_hash(sha384_hash)
        names = [c.name for c in candidates]
        assert "SHA-384" in names


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
