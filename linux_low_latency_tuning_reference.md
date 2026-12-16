# Linux Kernel Tuning for Low-Latency & HFT Reference Guide

A comprehensive OS-level reference covering core isolation, power state management, NUMA alignment, GRUB configuration, jitter verification (`ps`, `/proc/interrupts`, `ftrace`, `rdmsr`), and hardware/scheduler profiling (`perf`).

---

## 1. Core Low-Latency OS Practices

### 01. Isolate Trading Cores (`isolcpus` + `nohz_full` + `rcu_nocbs`)
* **The Problem:** By default, the Linux kernel scheduler distributes background daemons, hardware interrupts, and periodic timer ticks across all CPU cores, causing context switches and L1/L2 cache pollution.
* **`isolcpus`:** A kernel boot parameter (e.g., `isolcpus=domain,managed_irq,2-7`) that removes specified cores from the general SMP balancing scheduler so nothing runs on them unless explicitly pinned via `taskset` or `pthread_setaffinity_np`.
* **`nohz_full` (Adaptive Ticks):** Stops the kernel from sending periodic scheduling timer interrupts (typically 250Hz or 1000Hz) to isolated cores when only a single runnable thread is active on that core.
* **`rcu_nocbs` (RCU Offloading):** Moves Read-Copy-Update (RCU) kernel cleanup callbacks off isolated cores onto housekeeping cores, preventing background kernel synchronization from stalling your hot loop.

### 02. Disable C-States & Frequency Scaling
* **The Problem:** Modern CPUs save power by dropping clock speeds (P-states) or powering down core components during idle gaps (C-states). Waking a core from a deep sleep state (like C6) takes tens of microseconds and resets local caches.
* **Disable C-States (`intel_idle.max_cstate=0` / `processor.max_cstate=0`):** Forces the CPU to stay in C0 (fully active) or C1 at deepest, eliminating wake-up latency spikes during brief lulls in market data.
* **Performance Governor (`cpupower frequency-set -g performance`):** Locks the CPU at its maximum non-boost or sustained P-state frequency rather than dynamically ramping clocks up and down (`ondemand` or `powersave`). Disable Turbo Boost in BIOS when strict clock determinism is required.

### 03. Respect NUMA Topology
* **The Problem:** On multi-socket servers, each physical CPU socket has its own local RAM bank and local PCIe lanes (a NUMA node). Accessing memory or a network card attached to a *remote* socket forces data across the inter-socket interconnect (Intel UPI or AMD Infinity Fabric), adding ~40–100+ nanoseconds per hop and introducing interconnect contention.
* **Check Topology:** Use `lscpu` or `numactl --hardware` to map cores to NUMA nodes, and check `/sys/class/net/<nic>/device/numa_node` to identify which socket physically owns the PCIe NIC.
* **Co-locate Thread, Memory, and NIC:** Pin the trading thread to a core on the exact same NUMA node as the PCIe slot holding the NIC, and bind memory allocations locally (`numactl --cpunodebind=0 --membind=0`).

### 04. Measure Jitter at p99.9 & p99.99
* **The Problem:** Averages and medians (p50) hide OS noise. A kernel interrupt or SMI (System Management Interrupt) might occur once every few thousand packets, leaving p50 untouched while causing severe tail latency.
* **HDR Histograms:** High Dynamic Range (HDR) histograms record latency across orders of magnitude with high precision and low memory overhead, capturing p99, p99.9, p99.99, and max values across millions of samples.
* **Dev Box Baseline:** Even on a single-socket development machine without custom kernel boot flags, running `taskset -c <core>` alongside the `performance` governor removes the majority of scheduling and frequency-scaling variance during microbenchmarks.

---

## 2. How `isolcpus` Works: What Is Blocked vs. What Still Runs

Setting `isolcpus` only removes cores from the **general Linux user-space scheduler**—it does not completely lock the kernel out of those cores on its own.

### What `isolcpus` Stops
* **Unpinned user-space processes:** Normal applications (even those running as `root`) will never be automatically scheduled onto `isolcpus` cores by the load balancer.
* **Domain load balancing:** The kernel's SMP scheduler will not migrate tasks onto or off of those cores unless forced.

### What Still Runs on `isolcpus` Cores (and How to Block It)
* **Per-CPU kernel threads (`kworkers`, `ksoftirqd`, `migration`):** Every CPU core gets dedicated per-CPU kernel housekeeping threads bound specifically to that core.
* **Explicitly pinned processes:** Any process (run by `root` or a user with permissions) that calls `taskset`, `sched_setaffinity()`, or `pthread_setaffinity_np()` can still bind itself to an isolated core.
* **Managed device IRQs:** PCIe devices (such as NVMe drives or multi-queue NICs) can still route interrupts to isolated cores unless `isolcpus=domain,managed_irq,<cores>` is specified.
* **Timer ticks and unbound workqueues:** Without `nohz_full=<cores>`, the 250Hz/1000Hz scheduler tick still fires. Unbound kernel workqueues require `workqueue.unbound_cpus=<housekeeping_cores>` (or `/sys/devices/virtual/workqueue/cpumask`) to stay off isolated cores.

### Modern Alternative: `cpuset` via `systemd`
In modern Linux distributions, `isolcpus` is technically deprecated in favor of **cgroups v2 `cpuset` isolation** (`AllowedCPUs=` on `system.slice` and `user.slice` in `systemd`). However, low-latency deployments typically combine `isolcpus=domain,managed_irq,...` with `nohz_full`, `rcu_nocbs`, and `irqaffinity` because `cpuset` alone does not prevent certain kernel workqueues or managed IRQs from touching isolated cores.

---

## 3. Complete GRUB `CMDLINE` Template

Example `/etc/default/grub` configuration assuming **cores 0–1** are reserved for OS housekeeping and **cores 2–7** are isolated for trading/latency-critical threads:

```bash
# /etc/default/grub
GRUB_CMDLINE_LINUX_DEFAULT="quiet \
  isolcpus=domain,managed_irq,2-7 \
  nohz_full=2-7 \
  rcu_nocbs=2-7 \
  rcu_nocb_poll \
  irqaffinity=0-1 \
  kthread_cpus=0-1 \
  workqueue.unbound_cpus=0-1 \
  intel_idle.max_cstate=0 \
  processor.max_cstate=0 \
  idle=poll \
  nosoftlockup \
  nowatchdog \
  mce=ignore_ce \
  skew_tick=1 \
  tsc=reliable \
  clocksource=tsc"
```

Apply changes and reboot:
```bash
# Debian / Ubuntu
sudo update-grub && sudo reboot

# RHEL / Rocky / Alma
sudo grub2-mkconfig -o /boot/grub2/grub.cfg && sudo reboot
```

### Parameter Breakdown by Role

| Category | Parameter | Purpose |
| :--- | :--- | :--- |
| **Core & IRQ Isolation** | `isolcpus=domain,managed_irq,2-7` | Removes cores 2–7 from SMP load balancing (`domain`) and blocks automatic PCIe managed IRQ binding (`managed_irq`). |
| | `nohz_full=2-7` | Suppresses periodic scheduler timer ticks on cores 2–7 when <= 1 runnable task is present. |
| | `rcu_nocbs=2-7` & `rcu_nocb_poll` | Offloads RCU callbacks to housekeeping cores (`0-1`) and polls via kthreads to avoid wake-up IPIs. |
| | `irqaffinity=0-1` | Routes general hardware interrupts to cores 0–1 (also run `sudo systemctl disable --now irqbalance`). |
| | `kthread_cpus=0-1` & `workqueue.unbound_cpus=0-1` | Pins unbound kernel threads and workqueues strictly to housekeeping cores 0–1. |
| **Power & C-States** | `intel_idle.max_cstate=0` & `processor.max_cstate=0` | Disables deep CPU sleep states. *(On AMD EPYC/Ryzen, use `processor.max_cstate=1` or disable Global C-State Control in BIOS.)* |
| | `idle=poll` | Keeps idle cores spinning in a tight loop instead of `HLT`/`MWAIT` (omit if thermal headroom is tight). |
| **Watchdogs & Clocks** | `nowatchdog` & `nosoftlockup` | Disables kernel NMI and soft-lockup watchdog timers. |
| | `mce=ignore_ce` | Prevents polling/interrupts for corrected Machine Check Exceptions (e.g., single-bit ECC). |
| | `skew_tick=1` | Staggers residual timer ticks across cores to avoid lock contention. |
| | `tsc=reliable` & `clocksource=tsc` | Locks system clocksource to TSC and skips periodic clocksource watchdog checks. |

### Complementary `systemd` Configuration
Prevent `systemd` from spawning early boot services onto isolated cores by editing `/etc/systemd/system.conf`:

```ini
[Manager]
CPUAffinity=0 1
```

---

## 4. Verification Commands (`ps`, `/proc/interrupts`, `ftrace`, `rdmsr`)

*(Replace `2,3` or `2-7` with your actual isolated core list.)*

### 4.1 Verify Boot Parameters & Kernel Masks
```bash
# Confirm active kernel command line
cat /proc/cmdline

# Confirm which cores the kernel considers isolated
cat /sys/devices/system/cpu/isolated

# Confirm nohz_full status
cat /sys/devices/system/cpu/nohz_full
```

### 4.2 Check Scheduled Processes & Kernel Threads (`ps`)
```bash
# List all threads (including kernel threads) currently assigned to cores 2-7
ps -eLo pid,tid,psr,cls,pri,ni,comm | awk '$3 ~ /^[2-7]$/'

# Check CPU affinity masks for all non-kernel processes
ps -eo pid,comm | tail -n +2 | while read pid comm; do
  taskset -pc "$pid" 2>/dev/null
done | grep -E "2|3|4|5|6|7"
```
* **Normal:** Idle per-CPU kernel threads bound to each core (`migration/N`, `idle_inject/N`, `cpuhp/N`, `ksoftirqd/N`, `kworker/N:X`).
* **Red Flag:** User-space daemons (`systemd-*`, `sshd`, `irqbalance`, `dockerd`) or unbound `kworker/u*` threads.

### 4.3 Check Hardware & Software Interrupts (`/proc/interrupts` & `/proc/softirqs`)
```bash
# Watch interrupt counters in real time for cores 2 and 3 (columns shift by +1 from CPU number)
watch -d -n 1 "awk 'NR==1 || \$4 > 0 || \$5 > 0 {print \$1, \$4, \$5, \$NF}' /proc/interrupts"

# Snapshot softirqs across cores
cat /proc/softirqs
```
* **`LOC` (Local timer interrupts):** Should remain `0` or near-zero when `nohz_full` is active with 1 runnable thread.
* **`RES` (Rescheduling interrupts):** Should stay flat at `0`; increments indicate cross-core wake-up IPIs.
* **`CAL` (Function call interrupts):** Should stay near `0`; spikes indicate TLB shootdowns or kernel IPIs.
* **Device IRQs (`nvme0q*`, `mlx5_comp*`, `eth0`):** Must remain `0` on isolated cores (unless intentionally pinned for poll-mode/kernel-bypass).

### 4.4 Trace Runtime Events (`ftrace`)
```bash
# Enable tracing on core 2 only (bitmask 0x4 = CPU 2; 0x8 = CPU 3; 0xc = CPUs 2 & 3)
echo 0 > /sys/kernel/tracing/tracing_on
echo 4 > /sys/kernel/tracing/tracing_cpumask
echo 1 > /sys/kernel/tracing/events/sched/sched_switch/enable
echo 1 > /sys/kernel/tracing/events/irq/enable
echo 1 > /sys/kernel/tracing/events/workqueue/enable

# Record for 10 seconds
echo 1 > /sys/kernel/tracing/tracing_on
sleep 10
echo 0 > /sys/kernel/tracing/tracing_on

# Inspect every event that occurred on core 2
cat /sys/kernel/tracing/trace

# Clean up afterwards
echo 0 > /sys/kernel/tracing/events/enable
echo "" > /sys/kernel/tracing/trace
```

### 4.5 Check Hardware-Level SMIs (`rdmsr`)
```bash
# Read SMI count on core 2 (MSR 0x34 on Intel CPUs; requires msr-tools and modprobe msr)
sudo modprobe msr
sudo rdmsr -p 2 0x34
```
If this counter increments during runs, BIOS power/thermal management or BMC/IPMI polling is interrupting the silicon directly.

---

## 5. Profiling Performance, Cache Misses, Stalls & Preemptions (`perf`)

### 5.1 Overall CPU Efficiency, Cache Misses & Stalls (`perf stat`)
```bash
# Measure IPC, cache misses, TLB misses, and stalls on isolated core 2 for 10 seconds
sudo perf stat -C 2 \
  -e cycles,instructions,branches,branch-misses,\
cache-references,cache-misses,\
L1-dcache-loads,L1-dcache-load-misses,\
LLC-loads,LLC-load-misses,\
dTLB-load-misses,iTLB-load-misses,\
stalled-cycles-frontend,stalled-cycles-backend \
  -- sleep 10
```
* **IPC (`instructions / cycles`):** Tight, well-pipelined hot loops should hit **2.0–4.0+ IPC**. Below **1.0** indicates heavy memory stalls or branch mispredictions.
* **`LLC-load-misses`:** Last-Level Cache (L3) misses require main DRAM fetches (~50–100+ ns penalty).
* **`dTLB-load-misses`:** High Data TLB misses indicate 4KB page thrashing; use **2MB or 1GB HugePages** (`MAP_HUGETLB`).
* **`stalled-cycles-backend` vs. `stalled-cycles-frontend`:** Backend stalls indicate memory/execution port starvation; frontend stalls indicate instruction fetch/decode bottlenecks. *(Note: On newer Intel hybrid or AMD Zen CPUs, check `perf list` for `topdown-be-bound` / `topdown-fe-bound`.)*

### 5.2 Preemptions, Context Switches & OS Jitter (`perf stat` & `perf sched`)
```bash
# Count preemptions, migrations, and faults on core 2
sudo perf stat -C 2 \
  -e context-switches,cpu-migrations,minor-faults,major-faults,\
sched:sched_switch,sched:sched_wakeup,irq:irq_handler_entry \
  -- sleep 10
```
* **Target values:** `context-switches`, `cpu-migrations`, `major-faults`, and `minor-faults` (after `mlockall`) should all be **0**.

If `sched:sched_switch` is non-zero, pinpoint the offending task:
```bash
# Record scheduler events on core 2 for 5 seconds
sudo perf sched record -C 2 -- sleep 5

# View maximum scheduling latency and preemptions per task
sudo perf sched latency

# Inspect chronological log of every switch
sudo perf script
```

### 5.3 Pinpoint Code Hotspots & Cache Misses (`perf record` & `perf report`)
```bash
# Sample Last-Level Cache misses on core 2 at 1000 Hz (compile with -g -fno-omit-frame-pointer)
sudo perf record -C 2 -e LLC-load-misses -F 1000 --call-graph dwarf -- sleep 10

# View function-level breakdown
sudo perf report --stdio

# Inspect line-by-line assembly stall percentages for a specific function
sudo perf annotate <function_name>
```
*(Tip: For lowest recording overhead on production-like runs, omit `--call-graph` or use `--call-graph fp` with `-fno-omit-frame-pointer`.)*

### 5.4 Intel Top-Down Microarchitecture Analysis (`perf stat --topdown`)
```bash
# Categorize pipeline slots into Retiring, Bad Speculation, Frontend Bound, and Backend Bound
sudo perf stat --topdown -C 2 -- sleep 10
```
* **Retiring:** Useful work completed (higher is better).
* **Bad Speculation:** Cycles wasted on branch mispredictions (`[[likely]]` / `[[unlikely]]` or branchless logic can reduce this).
* **Backend Bound:** Stalls from L1/L2/L3 cache misses, DRAM latency, or store-buffer saturation.
