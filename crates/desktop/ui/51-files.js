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
    return Number.isNaN(date.getTime()) ? ['Date unavailable', `${seconds} s since epoch`] :
      [date.toLocaleDateString(undefined, { dateStyle: 'medium' }), date.toISOString().replace('T', ' ').replace('.000Z', ' UTC')];
  }

  function sizeLabel(bytes) {
    const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB', 'PiB', 'EiB'];
    let size = Number(bytes);
    let unit = 0;
    while (size >= 1024) { size /= 1024; unit++; }
    return `${size.toFixed(unit ? 1 : 0)} ${units[unit]}`;
  }

  observationScreen({
    route: 'files', title: 'Program files', detail: 'File details',
    columns: ['Program file', 'Service', 'Size and process'],
    source: 'Each row shows the program file reported for one process in this sample.',
    scope: 'The same file can appear under several processes. This is not a disk inventory or a history of file changes.',
    note: 'Mode bits describe owner, group and others, not effective access. File owner and group IDs are not reported.',
    empty: 'No program files were reported for the sampled processes. Refresh to check another sample.',
    placeholder: 'Search files, folders or services',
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
    rows(processes) {
      const paths = new Map();
      const rows = processes.filter(p => p.executable).map(process => {
        const file = process.executable;
        const path = text(file.path);
        const name = path.split('/').pop() || path;
        const mode = (file.mode & 0o7777).toString(8).padStart(4, '0');
        const access = permissions(file.mode);
        const size = sizeLabel(file.size_bytes);
        const [date, exact] = modified(file.mtime_secs);
        const title = typeof file.path === 'string' && name ? name : 'File name unavailable';
        const row = {
          process, file, name, key: process.key, tag: mode, title, subtitle: path, size,
          description: 'Program file reported for one sampled process.',
          overview: [['Path', path], ['Size', size], ['Modified', date]],
          fields: [['File ID', text(file.id)], ['Size (bytes)', file.size_bytes], ['Modified (UTC)', exact], ['Mode', `${mode} · ${access}`]]
        };
        // Number repeated paths in sample order, not as a file or process identity.
        if (typeof file.path === 'string' && file.path) {
          if (!paths.has(file.path)) paths.set(file.path, []);
          paths.get(file.path).push(row);
        }
        return row;
      });
      for (const group of paths.values()) {
        if (group.length < 2) continue;
        for (const [i, row] of group.entries()) {
          row.usage = `Process ${i + 1} of ${group.length}`;
          row.description = `${row.usage} in this sample with the same path.`;
        }
      }
      return rows;
    }
  });
})();
