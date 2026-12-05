# CyberGuard System — AI-Based Cyber Threat Monitoring System

**Data Structures Semester Project | Group #5 | Section BSAI-3B**

<img width="1194" height="1600" alt="CyberGuard System" src="https://github.com/user-attachments/assets/cb262605-0cf9-41b2-8197-c5ee5bd1d879" />

## Overview

**CyberGuard System** is a C++ desktop Security Operations Center (SOC) application built from scratch with **zero STL containers** and **zero external third-party libraries**. It simulates realistic network traffic and multi-stage cyberattacks, detects threats using six security rules, prioritizes alerts with dynamic aging, traces lateral movement paths via Breadth-First Search (BFS), and supports full multi-step analyst triage undo.

The project is provided in both a **standalone console backend** and a **single-file Win32 & GDI+ Tactical HUD GUI** for Windows (Visual Studio 2026).

---

## Repository Structure

| File / Folder | Description |
| :--- | :--- |
| `CyberGuard_Backend.cpp` | Standalone console application featuring all 5 hand-written data structures, 6 detection rules, interactive text menu, and report export. |
| `CyberGuard_Frontend.cpp` | Self-contained Windows GUI application built with Win32 & GDI+ featuring 5 interactive views, a 3D wireframe threat globe, live BFS radar, 5 dynamic themes, and AI AutoPilot. |
| `Modular_Backend/` | 3-File Format modular backend split for 2-member collaboration (`CoreStructures.h/.cpp`, `CyberGuardEngine.h/.cpp`, `main.cpp`). |
| `Group_5_AI-3B_CyberGuard_Report.docx` | Complete academic project report covering architecture, data structure implementations, complexities, and formatted source code. |
| `Group_Members.txt` | Group details, member names, roll numbers, and instructor information. |
| `CyberGuard_Poster.jpeg` | High-resolution project poster showcasing the CyberGuard System architecture and UI. |
| `README.md` | Project documentation and build instructions. |

---

## 5 Hand-Written Data Structures

| Data Structure | Classes | Purpose | Time Complexity |
| :--- | :--- | :--- | :--- |
| **Circular Queue (FIFO)** | `EventQueue`, `IntQueue`, `LogQueue` | Incoming event buffer (500 capacity), sliding time windows (30s / 60s), BFS queue, and rolling logs. | `O(1)` Enqueue / Dequeue |
| **Binary Max-Heap** | `AlertHeap` | Priority threat queue with deterministic tie-breaking and anti-starvation priority aging (`ApplyAging`). | `O(log n)` Insert / ExtractMax |
| **LIFO Stack** | `ActionStack`, `IntStack` | Multi-step analyst triage Undo history (restores alert + prior IP block state) and BFS path reversal. | `O(1)` Push / Pop |
| **53-Bucket Hash Table** | `ProfileTable`, `ProfileNode` | Separate-chaining IP risk profile table using the `djb2` hash function for fast block/blacklist checks. | `O(1)` avg Lookup / Insert |
| **Directed Graph** | `Graph`, `Edge` | Adjacency-list network topology with BFS reachability (blast radius) and shortest attack-path tracing. | `O(V + E)` BFS |

---

## Threat Detection Rules

1. **Brute Force** — 5+ failed logins within 60 seconds
2. **Account Compromise** — Successful login immediately following 5+ failed attempts
3. **Port Scan** — 8+ distinct ports probed within 30 seconds
4. **Data Exfiltration** — Single file transfer of 100 MB or more
5. **Blacklisted IP** — Contact from a known malicious address
6. **Off-Hours Admin Login** — Privileged `admin` / `root` login between `00:00` and `05:00`

---

## How to Build & Run

### 1. GUI Version (`CyberGuard_Frontend.cpp`) — Windows / Visual Studio 2026
1. Create a new **Empty C++ Project** in Visual Studio 2026.
2. Add `CyberGuard_Frontend.cpp` to **Source Files**.
3. Build and run (`Ctrl + F5`). Required Win32/GDI+ libraries (`gdiplus.lib`, `user32.lib`, `gdi32.lib`) are linked automatically via `#pragma comment`.

**GUI Keyboard Shortcuts:**
`[D]` Full Demo | `[P]` Process Queue | `[R]` Pop Next Alert | `[U]` Undo | `[L]` Live Feed | `[A]` AI AutoPilot | `[T]` Switch Theme | `[N]` Normal Traffic | `[E]` Export Report | `[1-5]` Switch Views

### 2. Console Backend (`CyberGuard_Backend.cpp`)
Compile with `g++` or Visual Studio:
```bash
g++ -std=c++17 -Wall -Wextra -Wpedantic CyberGuard_Backend.cpp -o CyberGuardConsole
./CyberGuardConsole
```

### 3. Modular 3-File Backend (`Modular_Backend/`)
```bash
g++ -std=c++17 -Wall -Wextra -Wpedantic Modular_Backend/CoreStructures.cpp Modular_Backend/CyberGuardEngine.cpp Modular_Backend/main.cpp -o CyberGuardModular
./CyberGuardModular
```

---

## Team & Credits

* **Group:** Group #5 (Section BSAI-3B)
* **Muhammad Moaz Shafie** — `25F-0029`
* **Sahrish Batool** — `25F-0038`
* **Course Instructor:** Shehroz Tariq
