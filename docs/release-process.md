# 发布与版本控制流程

本文件约定 xsscan 的版本号、分支、标签、提交流程与发布前检查项。`cmd/main.go` 中的 `var Version` 是唯一版本来源，其余位置由 CI 校验保持一致。

## 版本号

- 程序版本使用 `x.y.z`：
  - `x`：架构级变更或不兼容变更；
  - `y`：向后兼容的新功能；
  - `z`：向后兼容的缺陷修复与安全加固。
- 修订发布使用 `-rN` 标签（如 `v1.1.5-r1`），不改变程序版本号；修订必须基于已发布版本并记录在 `CHANGELOG.md`。
- 报告 Schema 独立于程序版本（当前为 `1.1`）。报告格式发生不兼容变更时才提升 Schema 主版本，并同步更新五种格式与发布说明。
- 发布后不移动、不重写已有标签；需要更正时发布新的 `-rN` 修订。

## 分支与提交

- `master` 始终保持可发布状态，发布标签只打在 `master` 已包含的提交上。
- 功能、修复与加固分支使用 `codex/vX.Y.Z-<topic>`，完成后合并回 `master`，删除已合并分支。
- 热修复从对应发布标签拉出 `codex/vX.Y.Z-hotfix`，合并后以新修订标签发布。
- 提交信息使用 Conventional Commits 前缀（`feat`、`fix`、`perf`、`chore`、`docs`、`test` 等）；提交与产物不得包含 AI 署名或本地生成文件。
- 禁止提交：`dist/`、报告与截图产物、凭据/令牌、`CLAUDE.md` / `AGENTS.md` 等本地开发记录。报告可能包含原始证据，绝不能作为源码提交。

## 版本一致性检查

```bash
python scripts/check_version.py
python scripts/check_version.py --tag v1.1.5-r1   # 校验标签与版本匹配
```

检查内容：

- `cmd/main.go` 的 `var Version` 格式为 `x.y.z`；
- `Makefile` 的 `VERSION ?= ...`、`CHANGELOG.md` 最新版本条目与 `cmd/main.go` 一致；
- `README.md` 引用了当前版本，`docs/releases/vX.Y.Z.md` 存在；
- 指定标签时，标签必须是 `vX.Y.Z` 或以 `-rN` 结尾。

该检查已接入 `.github/workflows/build.yml`；`release-candidate.yml` 从 `scripts/check_version.py --print-version` 读取版本，不再硬编码。

## 发布前清单

1. 在功能分支完成实现与测试，确认 `git status` 仅包含预期跟踪文件。
2. 同步更新：`cmd/main.go`（版本）、`Makefile`、`CHANGELOG.md`、`README.md`、`docs/releases/vX.Y.Z.md`。
3. 本地/CI 通过：
   - `go mod verify`
   - `go vet ./...`
   - `python scripts/check_version.py`
   - `python -m unittest discover -s test -p 'test_*.py'`
   - `go test -p 1 -count=1 -timeout 15m ./...`（需要真实 Chrome/GCC；不能以 `-short` 代替）
   - `go test -race -p 1 -count=1 -timeout 15m ./...`
   - 基线、微基准与五平台 `release-candidate.yml`。
4. 为新版本追加 `test/legacy-*.txt` 必测身份清单，确保既有测试身份逐项保留。
5. 合并到 `master`；等待 `master` 的 Regression 与 Release candidates 全部通过。
6. 组装并校验发布包（`SHA256SUMS`、`release-validation.json`、`BUILDINFO.json`），先创建草稿 Release，回下载核对哈希后再正式发布。
7. 发布后更新本地 `CLAUDE.md` / `AGENTS.md` 与文档索引（不入库）。

## 本地恢复点

本地临时恢复标签（例如 `adaptive-selfcheck-*-local`）只用于本机备份，不推送到远端，也不作为发布标签。
