// Display only the validated packet window on this snapshot. Never join it to
// sockets, callers or a previous page, including while following traffic.
window.networkPacketView = page => {
  'use strict';
  const check = page.coverage.checks.find(c => c.name === 'network_packets');
  if (!check || check.state === 'off') return null;
  const { el } = window.Desktop;
  const box = el('section', 'net-totals');
  const title = el('h3', '', 'Host packets');
  box.append(title);
  const w = page.packets;
  if (!w) {
    const reason = check.state === 'restart_required' ? 'Restart required to start collection.' :
      check.state === 'paused' ? 'Collection paused.' : check.state === 'stale' ? 'Last check expired.' : 'Capture unavailable.';
    box.append(el('p', 'muted', reason));
    return box;
  }
  const expire = () => box.replaceChildren(title, el('p', 'muted', 'Packet window expired. Refresh to check coverage.'));
  const left = window.Agent.packetRemaining(w);
  if (left <= 0) {
    expire();
    return box;
  }
  setTimeout(expire, left);
  box.append(el('p', 'muted', 'Fixed unicast headers only. Host copies, not wire totals or proof of delivery. No caller attribution. Application and socket filters do not apply.'),
    el('p', 'muted', `Boot time ${w.since}–${w.checked} ns · Kernel drops ${w.kernel_dropped} · Rejected ${w.rejected} · Omitted ${w.omitted}`));
  if (!page.coverage.udp) box.append(el('p', 'muted', 'UDP packets are not measured (agent.udp_monitor is off).'));
  if (w.partial) box.append(el('p', '', 'Partial coverage. Unverified local endpoints excluded.'));
  if (!w.peers.length) box.append(el('p', 'muted', 'No packet groups measured in this window.'));
  const names = { 1: 'ICMP', 6: 'TCP', 17: 'UDP', 58: 'ICMPv6' };
  const more = el('details');
  if (w.peers.length > 4) more.append(el('summary', '', `Show ${w.peers.length - 4} more groups`));
  for (const [i, row] of w.peers.entries()) {
    const label = names[row.protocol] ? `${names[row.protocol]} (${row.protocol})` : `IP protocol ${row.protocol}`;
    const icmp = row.icmp ? ` · Type ${row.icmp[0]} · Code ${row.icmp[1]}` : '';
    const group = el('div', 'net-total');
    group.append(el('strong', 'mono', row.peer), el('p', '', `${row.count} ${row.direction} · ${label}${icmp} · Interface ${row.ifindex}`));
    (i < 4 ? box : more).append(group);
  }
  if (w.peers.length > 4) box.append(more);
  return box;
};
