# -*- coding: utf-8 -*-
"""Comprehensive edge-case unit tests for Privacy Guard redaction engine."""

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from redactor import (
    VaultState,
    detect_sensitive_spans,
    is_valid_bank_card,
    is_valid_cn_id,
    mask_preview,
    redact_text,
    restore_text,
)


def make_valid_cn_id(prefix17: str) -> str:
    weights = (7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2)
    codes = "10X98765432"
    check = codes[sum(int(c) * w for c, w in zip(prefix17, weights)) % 11]
    return prefix17 + check


def make_valid_luhn(prefix15: str) -> str:
    digits = [int(c) for c in prefix15]
    # Append placeholder 0 then compute check digit
    total = 0
    for idx, n in enumerate(reversed(digits + [0])):
        if idx % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    check = (10 - (total % 10)) % 10
    return prefix15 + str(check)


class TestValidators(unittest.TestCase):
    def test_cn_id_checksum_valid_and_invalid(self):
        valid_id = make_valid_cn_id("11010519920815003")
        self.assertTrue(is_valid_cn_id(valid_id))
        # Flip last digit -> invalid checksum (e.g. random 18-digit order ID)
        bad_last = "0" if valid_id[-1] != "0" else "1"
        self.assertFalse(is_valid_cn_id(valid_id[:17] + bad_last))
        # Invalid calendar date (Feb 30)
        self.assertFalse(is_valid_cn_id(make_valid_cn_id("11010519920230001")))

    def test_bank_card_luhn_valid_and_invalid(self):
        valid_card = make_valid_luhn("622202100112345")
        self.assertTrue(is_valid_bank_card(valid_card))
        # Space-grouped formatting
        grouped = f"{valid_card[:4]} {valid_card[4:8]} {valid_card[8:12]} {valid_card[12:]}"
        self.assertTrue(is_valid_bank_card(grouped))
        # Flip check digit -> invalid Luhn
        bad_last = "0" if valid_card[-1] != "0" else "1"
        self.assertFalse(is_valid_bank_card(valid_card[:15] + bad_last))
        # Trivial repeated digits rejected
        self.assertFalse(is_valid_bank_card("0000000000000000"))


class TestRedactorEngine(unittest.TestCase):
    def test_idempotent_tokens_and_full_restoration(self):
        vault = VaultState()
        valid_id = make_valid_cn_id("31010419900512123")
        valid_card = make_valid_luhn("622848001888888")
        sample = (
            f"甲方手机：13812345678，身份证：{valid_id}，收款卡号：{valid_card}，"
            f"邮箱：alice.wang@example.com。请再次核对手机号 13812345678 和订单号 202612220001999999。"
        )
        res = redact_text(sample, vault, mode="standard")

        self.assertTrue(res.changed)
        # Same phone repeated twice must reuse the exact same placeholder
        self.assertEqual(res.redacted_text.count("⟪PG:CN_PHONE:001⟫"), 2)
        self.assertIn("⟪PG:CN_ID:001⟫", res.redacted_text)
        self.assertIn("⟪PG:BANK_CARD:001⟫", res.redacted_text)
        self.assertIn("⟪PG:EMAIL:001⟫", res.redacted_text)
        # Random 18-digit order number (fails GB11643 & Luhn) must stay untouched!
        self.assertIn("202612220001999999", res.redacted_text)
        # Raw secrets must not leak
        self.assertNotIn("13812345678", res.redacted_text)
        self.assertNotIn(valid_id, res.redacted_text)
        self.assertNotIn(valid_card, res.redacted_text)

        # Simulate LLM draft referencing placeholders verbatim
        llm_reply = (
            "已审核完成：甲方（⟪PG:CN_ID:001⟫）联系电话 ⟪PG:CN_PHONE:001⟫ 与邮箱 ⟪PG:EMAIL:001⟫ "
            "及打款账户 ⟪PG:BANK_CARD:001⟫ 均已核对一致。"
        )
        restored = restore_text(llm_reply, vault)
        self.assertEqual(restored.restored_count, 4)
        self.assertEqual(restored.unknown_tokens, ())
        self.assertIn("13812345678", restored.restored_text)
        self.assertIn(valid_id, restored.restored_text)
        self.assertIn(valid_card, restored.restored_text)
        self.assertIn("alice.wang@example.com", restored.restored_text)

    def test_high_severity_credentials_and_pem_key(self):
        vault = VaultState()
        fake_sk = "sk-proj-" + "AbCdEfGh1234567890XyZ987"
        fake_gh = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1L2M3"
        fake_pem = (
            "-----BEGIN RSA PRIVATE KEY-----\n"
            "MIIBOgIBAAJBALeFakeKeyMaterialLineOne1234567890\n"
            "-----END RSA PRIVATE KEY-----"
        )
        text = f"测试配置：OPENAI={fake_sk}\nGITHUB={fake_gh}\n{fake_pem}"
        res = redact_text(text, vault, mode="standard")

        self.assertEqual(res.counts_by_category.get("API_KEY"), 2)
        self.assertEqual(res.counts_by_category.get("PRIVATE_KEY"), 1)
        self.assertIn("API_KEY", res.high_severity_hits)
        self.assertIn("PRIVATE_KEY", res.high_severity_hits)
        self.assertNotIn(fake_sk, res.redacted_text)
        self.assertNotIn(fake_gh, res.redacted_text)
        self.assertNotIn("MIIBOgIBAA", res.redacted_text)

    def test_strict_mode_ipv4_skips_localhost(self):
        vault = VaultState()
        text = "本地调试 http://127.0.0.1:8000 和生产服务器 47.98.120.45 均需检查。"
        res_std = redact_text(text, vault, mode="standard")
        self.assertFalse(res_std.changed)

        res_strict = redact_text(text, vault, mode="strict")
        self.assertTrue(res_strict.changed)
        self.assertIn("127.0.0.1", res_strict.redacted_text)
        self.assertNotIn("47.98.120.45", res_strict.redacted_text)
        self.assertIn("⟪PG:IPV4:001⟫", res_strict.redacted_text)

    def test_custom_terms_and_category_filtered_restore(self):
        vault = VaultState()
        text = "项目代号「星海计划」由周明远负责，联系 13900001111。"
        res = redact_text(text, vault, mode="standard", custom_terms=("星海计划", "周明远"))
        self.assertEqual(res.counts_by_category.get("CUSTOM"), 2)
        self.assertEqual(res.counts_by_category.get("CN_PHONE"), 1)

        # Partial restore: only CUSTOM, keep CN_PHONE masked
        partial = restore_text(res.redacted_text, vault, categories=("CUSTOM",))
        self.assertEqual(partial.restored_count, 2)
        self.assertIn("星海计划", partial.restored_text)
        self.assertIn("周明远", partial.restored_text)
        self.assertIn("⟪PG:CN_PHONE:001⟫", partial.restored_text)

    def test_existing_placeholder_not_re_redacted(self):
        vault = VaultState()
        already = "保留已有占位符 ⟪PG:CN_PHONE:001⟫ 不要重复替换"
        spans = detect_sensitive_spans(already, mode="strict", custom_terms=("CN_PHONE",))
        self.assertEqual(spans, [])

    def test_mask_preview_never_returns_full_secret(self):
        self.assertNotIn("13812345678", mask_preview("CN_PHONE", "13812345678"))
        self.assertEqual(mask_preview("EMAIL", "alice.wang@example.com"), "al***@example.com")


if __name__ == "__main__":
    unittest.main()
