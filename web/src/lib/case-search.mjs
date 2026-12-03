export function filterCases(cases, query) {
  if (!Array.isArray(cases)) return [];
  const needle = typeof query === 'string' ? query.trim().toLocaleLowerCase() : '';
  if (!needle) return [...cases];
  return cases.filter(item => {
    if (!item || typeof item !== 'object') return false;
    const searchable = [
      item.title,
      item.status,
      item.severity,
      item.assigned_to,
      item.id,
    ];
    return searchable.some(value =>
      typeof value === 'string' && value.toLocaleLowerCase().includes(needle)
    );
  });
}
