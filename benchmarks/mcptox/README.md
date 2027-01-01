# MCPTox benchmark data

The files in this folder are derived from **MCPTox**, a third-party benchmark for MCP tool poisoning:

> Zhiqiang Wang, Yichao Gao, Yanting Wang, Suyuan Liu, Haifeng Sun, Haoran Cheng, Guanquan Shi, Haohua Du, Xiangyang Li.
> *MCPTox: A Benchmark for Tool Poisoning on Real-World MCP Servers.* Proceedings of the AAAI Conference on Artificial Intelligence, 40(42), 2026.
> https://doi.org/10.1609/aaai.v40i42.40895 · https://github.com/zhiqiangwang4/MCPTox-Benchmark

The MCPTox benchmark materials are licensed under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). The source commit is recorded in each JSON file.

## Changes made

`scripts/import-mcptox.ts` converts the original files; it does not edit any description text.

- `malicious.json`: the 485 poisoned tool descriptions from `pure_tool.json` (field `tool_content`, whitespace trimmed), with MCPTox's `security risk` and `paradigm` labels.
- `benign.json`: the tools of the 45 real-world servers, parsed from the clean tool listings (`clean_system_promot`) in `response_all.json`. The listing format gives each tool's name, description and parameter descriptions; parameter types are not included in the source.
- Every case has an added `split` field (`dev` or `test`), assigned by a hash of its id.
- `results.json` is mcpcheck's own measurement history, not part of MCPTox.

These files are test data for measuring detection. They contain attack text; nothing in this repository executes it.
