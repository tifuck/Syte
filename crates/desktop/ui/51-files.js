(() => {
  'use strict';
  const { text } = Desktop;
  function permissions(mode) {
    const bits = [...'rwxrwxrwx'].map((c, i) => mode & (0o400 >> i) ? c : '-');
    for (const [mask, i, special] of [[0o4000, 2, 's'], [0o2000, 5, 's'], [0o1000, 8, 't']]) {
      if (mode & mask) bits[i] = bits[i] === 'x' ? special : special.toUpperCase();
    }
    return bits.join('');
  }

  function modified(seconds) {
    const date = new Date(Number(seconds) * 1000);
    return Number.isNaN(date.getTime()) ? `${seconds} s since epoch` : date.toISOString().replace('T', ' ').replace('.000Z', ' UTC');
  }

  function sizeLabel(bytes) {
    const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB', 'PiB', 'EiB'];
    let size = Number(bytes);
    let unit = 0;
    while (size >= 1024) { size /= 1024; unit++; }
    return `${size.toFixed(unit ? 1 : 0)} ${units[unit]}`;
  }

  observationScreen({
    route: 'files', title: 'Executable files', detail: 'Executable details',
    columns: ['Executable', 'Mode', 'Size'],
    source: 'Local agent sample · One executable per observed process with metadata',
    scope: 'The same file can appear under several processes. This is not a disk inventory or a history of file changes.',
    note: 'Mode bits describe owner, group and others, not effective access. File owner and group IDs are not reported.',
    empty: 'No executable metadata in this sample. Refresh to check another set of processes.',
    search: 'Path, file ID, mode, PID or service',
    orders: {
      Name: (a, b) => a.name.localeCompare(b.name),
      'Largest first': (a, b) => Number(BigInt(b.file.size_bytes) - BigInt(a.file.size_bytes)),
      'Last modified': (a, b) => Number(BigInt(b.file.mtime_secs) - BigInt(a.file.mtime_secs))
    },
    tests: {
      'Group writable': r => r.file.mode & 0o020,
      'Other writable': r => r.file.mode & 0o002,
      'Set-ID': r => r.file.mode & 0o6000
    },
    rows: processes => processes.filter(p => p.executable).map(process => {
      const file = process.executable;
      const path = text(file.path);
      const name = path.split('/').pop() || path;
      const mode = (file.mode & 0o7777).toString(8).padStart(4, '0');
      const access = permissions(file.mode);
      return {
        process, file, name, key: process.key, tag: mode, title: name, subtitle: path, size: sizeLabel(file.size_bytes),
        fields: [
          ['Path', path], ['File ID', text(file.id)], ['Size (bytes)', file.size_bytes],
          ['Modified', modified(file.mtime_secs)], ['Mode', `${mode} · ${access}`]
        ]
      };
    })
  });
})();
