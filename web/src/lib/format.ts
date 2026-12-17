export function formatBytes(bytes: number | undefined | null): string {
	if (!bytes || bytes <= 0) return '0 B';
	const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB'];
	const i = Math.min(units.length - 1, Math.floor(Math.log(bytes) / Math.log(1024)));
	const value = bytes / Math.pow(1024, i);
	return `${value >= 100 || i === 0 ? value.toFixed(0) : value.toFixed(1)} ${units[i]}`;
}

export function formatNumber(n: number | undefined | null): string {
	if (n == null || Number.isNaN(n)) return '0';
	if (n >= 1_000_000) return `${(n / 1_000_000).toFixed(2)}M`;
	if (n >= 1_000) return `${(n / 1_000).toFixed(1)}k`;
	return n.toLocaleString();
}

export function formatDateTime(ts: string | number | undefined | null): string {
	if (!ts) return '—';
	const d = typeof ts === 'number' ? new Date(ts * 1000) : new Date(ts);
	if (Number.isNaN(d.getTime())) return String(ts);
	return d.toLocaleString(undefined, {
		year: 'numeric',
		month: 'short',
		day: '2-digit',
		hour: '2-digit',
		minute: '2-digit'
	});
}

export function formatRelativeTime(ts: string | number | undefined | null): string {
	if (!ts) return 'Never';
	const d = typeof ts === 'number' ? new Date(ts * 1000) : new Date(ts);
	if (Number.isNaN(d.getTime())) return String(ts);
	const diffSec = Math.round((Date.now() - d.getTime()) / 1000);
	if (Math.abs(diffSec) < 5) return 'just now';
	if (diffSec > 0) {
		if (diffSec < 60) return `${diffSec}s ago`;
		if (diffSec < 3600) return `${Math.floor(diffSec / 60)}m ago`;
		if (diffSec < 86400) return `${Math.floor(diffSec / 3600)}h ago`;
		return `${Math.floor(diffSec / 86400)}d ago`;
	}
	const future = -diffSec;
	if (future < 3600) return `in ${Math.floor(future / 60)}m`;
	if (future < 86400) return `in ${Math.floor(future / 3600)}h`;
	return `in ${Math.floor(future / 86400)}d`;
}

export function daysUntil(ts: string | undefined | null): number | null {
	if (!ts) return null;
	const d = new Date(ts);
	if (Number.isNaN(d.getTime())) return null;
	return Math.ceil((d.getTime() - Date.now()) / (1000 * 60 * 60 * 24));
}

export function splitLinesOrCommas(raw: string): string[] {
	return raw
		.split(/[\n,]+/)
		.map((s) => s.trim())
		.filter((s) => s.length > 0);
}

export function joinLines(list: string[] | undefined): string {
	return (list ?? []).join('\n');
}

export function formatNodeRegion(node: {
	location?: string | null;
	continent?: string | null;
	country?: string | null;
}): string {
	const loc = (node.location ?? '').trim();
	const geo = [node.continent?.trim().toUpperCase(), node.country?.trim().toUpperCase()]
		.filter(Boolean)
		.join(' / ');
	if (loc && geo) return `${loc} · ${geo}`;
	return loc || geo || '—';
}
