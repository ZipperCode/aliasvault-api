# AliasVault CLI Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build a small Python CLI that logs into a real AliasVault server, persists tokens, refreshes them automatically, creates and deletes mailbox aliases by syncing the vault, and lists/gets/deletes emails.

**Architecture:** Keep the tool as a small module set around a shared HTTP client and a local JSON session store. Reuse AliasVault's SRP login flow and vault-sync model so alias creation/deletion changes the real vault rather than inventing a parallel mailbox model.

**Tech Stack:** Python 3, `requests`, `srptools`, `argon2-cffi`, `cryptography`, `pytest`

---

### Task 1: Project Scaffold And Session Storage

**Files:**
- Create: `vault_cli/__init__.py`
- Create: `vault_cli/config.py`
- Create: `vault_cli/store.py`
- Create: `tests/test_store.py`
- Create: `requirements.txt`

- [ ] **Step 1: Write the failing test**
- [ ] **Step 2: Run test to verify it fails**
- [ ] **Step 3: Write minimal implementation**
- [ ] **Step 4: Run test to verify it passes**

### Task 2: HTTP Client And Token Lifecycle

**Files:**
- Create: `vault_cli/client.py`
- Create: `vault_cli/auth.py`
- Create: `tests/test_client.py`

- [ ] **Step 1: Write the failing test**
- [ ] **Step 2: Run test to verify it fails**
- [ ] **Step 3: Write minimal implementation**
- [ ] **Step 4: Run test to verify it passes**

### Task 3: Vault Sync And Alias Operations

**Files:**
- Create: `vault_cli/vault_ops.py`
- Create: `vault_cli/aliases.py`
- Create: `tests/test_aliases.py`

- [ ] **Step 1: Write the failing test**
- [ ] **Step 2: Run test to verify it fails**
- [ ] **Step 3: Write minimal implementation**
- [ ] **Step 4: Run test to verify it passes**

### Task 4: Email Operations And CLI Commands

**Files:**
- Create: `vault_cli/emails.py`
- Create: `main.py`
- Create: `tests/test_main.py`

- [ ] **Step 1: Write the failing test**
- [ ] **Step 2: Run test to verify it fails**
- [ ] **Step 3: Write minimal implementation**
- [ ] **Step 4: Run test to verify it passes**

### Task 5: Integration Verification

**Files:**
- Modify: `README.md`

- [ ] **Step 1: Add usage notes and environment assumptions**
- [ ] **Step 2: Run `pytest -q`**
- [ ] **Step 3: Run `python main.py --help`**
