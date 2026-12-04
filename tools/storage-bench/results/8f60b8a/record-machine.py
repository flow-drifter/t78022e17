"""Run an unmodified storage benchmark and record its machine and competing CPU load."""
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import sys
import threading
import time

# This is a recorder for this pinned campaign, not an arbitrary command runner. Resolve
# command/output arguments through fixed campaign locations before launching or writing.
repo = Path(subprocess.check_output(['git', 'rev-parse', '--show-toplevel'], text=True).strip())
results = repo / 'tools/storage-bench/results/8f60b8a'
binary = repo / 'work/272/storage-target/release/storage-bench'
repeats = {'hagezi': 3, 'scale-10': 3, 'scale-50': 2, 'scale-150': 1,
           'large-feed': 1, 'large-feed-packed': 1, 'chunk-500k': 1}
outputs = {str(results / name / f'machine-core-{i}.json'):
           (results / name / f'machine-core-{i}.json', name, i)
           for name, count in repeats.items() for i in range(1, count + 1)}
try:
    out, name, repeat = outputs[sys.argv[1]]
except (KeyError, IndexError):
    sys.exit('Expected a known absolute machine-core-N.json campaign output')
workload_name = {'large-feed-packed': 'large-feed', 'chunk-500k': 'scale-10'}.get(name, name)
workload = repo / 'work/272/storage/workloads' / workload_name
result = results / name / f'core-{repeat}.json'
stores_root = repo / 'work/272/storage/stores'
# Select an existing campaign scratch directory; do not pass command-line values through.
stores = {str(p): p for p in stores_root.iterdir()
          if p.is_dir() and re.fullmatch(re.escape(name) + r'\.[A-Za-z0-9]+', p.name)}
if (len(sys.argv) != 12 or Path(sys.argv[2]).resolve() != binary.resolve()
        or sys.argv[3:7] != ['run', '--layout', 'core', '--workload']
        or sys.argv[8] != '--dir' or sys.argv[10] != '--out'
        or sys.argv[7] != str(workload) or sys.argv[11] != str(result)):
    sys.exit('Expected the pinned core campaign command and matching workload/result')
try:
    store = stores[sys.argv[9]]
except KeyError:
    sys.exit('Expected an existing scratch directory for this campaign profile')
command = [str(binary), 'run', '--layout', 'core', '--workload', str(workload),
           '--dir', str(store), '--out', str(result)]
def read(path):
    return Path(path).read_text().strip()
def snapshot(pid):
    cpu = [int(x) for x in read('/proc/stat').splitlines()[0].split()[1:]]
    # Exclude idle, iowait and guest (guest is already included in user/nice).
    busy = sum(cpu[:3]) + sum(cpu[5:8])
    try:
        fields = read(f'/proc/{pid}/stat').rsplit(')', 1)[1].split()
        proc = int(fields[11]) + int(fields[12])
    except FileNotFoundError:
        proc = None
    return {'monotonic_s': time.monotonic(), 'busy_ticks': busy, 'process_ticks': proc,
            'loadavg': read('/proc/loadavg')}

meta = {'observer_version': 4,
        'observer_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        'build_commit': '31327c8b82e579638b5bd4537e00c0796bfd2be5',
        'checkout_commit': subprocess.check_output(['git','rev-parse','HEAD'],text=True).strip(),
        'build_command': 'CARGO_BUILD_JOBS=1 cargo build --release --locked --manifest-path tools/storage-bench/Cargo.toml',
        'rustc': subprocess.check_output(['rustc','-Vv'],text=True),
        'product_commit': '8f60b8a9aeb16be06735918c0729054adb9d48d7',
        'command': command, 'started_utc': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),
        'kernel': platform.release(), 'cpu_model': next(x.split(':',1)[1].strip() for x in read('/proc/cpuinfo').splitlines() if x.startswith('model name')),
        'online_cpus': os.cpu_count(), 'affinity_cpus': sorted(os.sched_getaffinity(0)),
        'cpu_max': read('/sys/fs/cgroup/cpu.max'), 'memory_max': read('/sys/fs/cgroup/memory.max'),
        'meminfo': read('/proc/meminfo'), 'cpu_stat_before': read('/sys/fs/cgroup/cpu.stat'),
        'processes_before': subprocess.check_output(['ps','-eo','pid,comm,pcpu,pmem','--sort=-pcpu'],text=True),
        'binary_sha256': hashlib.sha256(Path(command[0]).read_bytes()).hexdigest(),
        'env': {k:os.environ.get(k,'') for k in ['BENCH_SORT_PACK','BENCH_SQL_CHUNK','BENCH_REGISTRY','RUSTFLAGS','CARGO_BUILD_JOBS']},
        'ticks_per_second': os.sysconf('SC_CLK_TCK'),
        'sampling_note': '1 s /proc/stat busy CPU less benchmark process CPU. Whole-run contention uses the sampled interval. Phase receipt windows are shifted by post-workload accounting and are not observed phase boundaries; their load estimates are diagnostic only, and phase contention remains unknown. >0.25 foreign cores marks whole-run contention; tails are upper bounds.'}
# Open the sink before starting anything that needs cleanup.
with out.with_suffix('.log').open('w') as log:
    proc = subprocess.Popen(command, stderr=subprocess.PIPE, text=True)
    stop = threading.Event()
    thread = None
    try:
        samples = [snapshot(proc.pid)]
        def sample():
            while not stop.wait(1):
                samples.append(snapshot(proc.pid))
        thread = threading.Thread(target=sample)
        thread.start()
        phases = []
        for line in proc.stderr:
            log.write(line)
            log.flush()
            print(line, end='', flush=True)
            m = re.match(r'  \[([^]]+)\] ([\d.]+)s ', line)
            if m:
                end = time.monotonic()
                phases.append({'name':m[1], 'from_s':end-float(m[2]), 'to_s':end})
        rc = proc.wait()
    finally:
        stop.set()
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
        if thread is not None and thread.ident is not None:
            thread.join()
        proc.stderr.close()
intervals = []
for a,b in zip(samples,samples[1:]):
    if a['process_ticks'] is None or b['process_ticks'] is None:
        continue
    secs = b['monotonic_s'] - a['monotonic_s']
    foreign = max(0,(b['busy_ticks']-a['busy_ticks']-b['process_ticks']+a['process_ticks'])/meta['ticks_per_second']/secs)
    intervals.append((a['monotonic_s'],b['monotonic_s'],foreign))
sampled_span = sum(b-a for a,b,_ in intervals)
run_foreign = sum((b-a)*f for a,b,f in intervals)/sampled_span if sampled_span else None
for p in phases:
    weights = [(max(0,min(b,p['to_s'])-max(a,p['from_s'])),f) for a,b,f in intervals]
    span = sum(w for w,f in weights)
    p['receipt_window_estimate'] = {
        'sampled_s': span,
        'foreign_cpu_mean': sum(w*f for w,f in weights)/span if span else None,
    }
    p['phase_boundaries_observed'] = False
    p['foreign_cpu_mean'] = None
    p['contended'] = None
meta.update({'run_sampled_s': sampled_span, 'run_foreign_cpu_mean': run_foreign,
             'run_contended': run_foreign > .25 if run_foreign is not None else None})
meta.update({'exit_code':rc, 'cpu_stat_after':read('/sys/fs/cgroup/cpu.stat'), 'samples':samples, 'phases':phases})
out.write_text(json.dumps(meta,indent=2)+'\n')
sys.exit(rc)
