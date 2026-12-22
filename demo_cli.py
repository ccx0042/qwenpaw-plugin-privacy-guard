# -*- coding: utf-8 -*-
"""5-second standalone CLI demo for Privacy Guard Hook (no API keys required)."""

from redactor import VaultState, redact_text, restore_text


def main() -> None:
    vault = VaultState()
    sample_prompt = (
        "请帮我审查下面这段自由职业外包协议条款并起草回复邮件：\n"
        "甲方联系人：周明远，手机：13812345678，邮箱：zhou.mingyuan@studio-demo.cn，"
        "身份证号：110105199208150037，对公参考订单号：202612220001999999。\n"
        "顺便帮我看看测试脚本里的 Key 怎么改环境变量：sk-proj-AbCdEfGh1234567890XyZ987\n"
        "注：请再次确认甲方联系电话 13812345678 与项目代号「星海计划」。"
    )

    print("=== [1] 用户原始输入（含敏感信息 + 普通订单号） ===")
    print(sample_prompt)
    print()

    outcome = redact_text(
        sample_prompt,
        vault,
        mode="standard",
        custom_terms=("周明远", "星海计划"),
    )
    print("=== [2] PRE_DISPATCH Hook 拦截脱敏后发往云端大模型的内容 ===")
    print(outcome.redacted_text)
    print(f"\n[命中汇总] {outcome.counts_by_category}")
    print("[审计日志预览（不落盘原文）]")
    for item in outcome.detections:
        print(f"  - {item['category']:<10} {item['token']}  preview={item['preview']}")
    print()

    simulated_llm_reply = (
        "尊敬的⟪PG:CUSTOM:001⟫先生：\n"
        "关于「⟪PG:CUSTOM:002⟫」合作协议，您的身份信息（⟪PG:CN_ID:001⟫）与联系电话（⟪PG:CN_PHONE:001⟫）"
        "已确认无误，正式版将发送至 ⟪PG:EMAIL:001⟫。订单号 202612220001999999 已同步登记。\n"
        "代码建议：请立刻移除硬编码的 ⟪PG:API_KEY:001⟫，改为读取 os.environ['API_KEY']。"
    )
    print("=== [3] 云端大模型基于占位符生成的回复 ===")
    print(simulated_llm_reply)
    print()

    restored = restore_text(simulated_llm_reply, vault)
    print(f"=== [4] 本地 /privacy restore 还原结果（已还原 {restored.restored_count} 处） ===")
    print(restored.restored_text)


if __name__ == "__main__":
    main()
