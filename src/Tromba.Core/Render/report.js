(() => {
    'use strict';
    const tools = document.getElementById('tools');
    if (!tools) return;
    const all = (selector, root = document) => Array.from(root.querySelectorAll(selector));
    const query = tools.querySelector('input');
    const status = tools.querySelector('[role=status]');
    const labels = {
        status: 'Status', severity: 'Severity', engine: 'Engine', category: 'Category', ecosystem: 'Ecosystem', project: 'Project',
        relationship: 'Relationship', environment: 'Environment', fix: 'Fix', kev: 'KEV',
        reachability: 'Reachability', baseline: 'Baseline', policy: 'Policy', change: 'Upgrade',
        resolution: 'Metadata', source: 'License source', curation: 'Curation', curator: 'Override author', review: 'Review by',
        license: 'License', tier: 'Risk tier', identified: 'Identification', author: 'Author',
        kind: 'Decision', expiry: 'Expiry', scope: 'Scope', attribution: 'Attribution'
    };
    const collator = new Intl.Collator('en', { numeric: true, sensitivity: 'base' });
    const options = new Map(Object.keys(labels).map(key => [key, new Set()]));
    const items = all('[data-item]').map(row => {
        const facts = all('[data-fact]', row).map(span => {
            const fact = { ...span.dataset };
            for (const [key, values] of options) if (fact[key]) values.add(fact[key]);
            fact.text = Object.values(fact).join(' ').toLowerCase();
            return fact;
        });
        return { row, facts };
    });
    const mirrors = all('[data-mirror]');
    const sections = all('details');
    const fields = new Map();
    for (const [key, values] of options) {
        if (!values.size) continue;
        const label = document.createElement('label');
        label.textContent = labels[key];
        const select = document.createElement('select');
        select.add(new Option('All', ''));
        for (const value of [...values].sort(collator.compare)) select.add(new Option(value, value));
        select.addEventListener('change', update);
        fields.set(key, select);
        label.append(select);
        tools.querySelector('.fields').append(label);
    }

    function update() {
        const text = query.value.trim().toLowerCase();
        const active = [...fields].filter(([, field]) => field.value);
        const filtering = text || active.length;
        const visible = new Set();
        let count = 0;
        for (const { row, facts } of items) {
            const show = !filtering || facts.some(fact => fact.text.includes(text)
                && active.every(([key, field]) => fact[key] === field.value));
            row.hidden = !show;
            if (show) {
                count++;
                if (row.dataset.key) visible.add(row.dataset.key);
            }
        }
        for (const row of mirrors) row.hidden = !visible.has(row.dataset.mirror);
        const filters = active.map(([key, field]) => labels[key] + ' = ' + field.value);
        if (text) filters.unshift('Search = ' + query.value.trim());
        status.textContent = (count ? '' : 'No matches. ') + 'Showing ' + count + ' of ' +
            items.length + ' ' + tools.dataset.unit + (filters.length ? ' · ' + filters.join(' · ') : '');
        for (const section of all('.section')) {
            const rows = section.querySelectorAll('[data-item], [data-mirror]');
            if (rows.length) section.hidden = !section.querySelector('[data-item]:not([hidden]), [data-mirror]:not([hidden])');
        }
        if (filtering) {
            for (const table of all('table[data-grid]')) {
                const section = table.closest('details');
                if (section && table.querySelector('[data-item]:not([hidden])')) section.open = true;
            }
        }
    }
    function clear() {
        query.value = '';
        for (const field of fields.values()) field.value = '';
    }
    query.addEventListener('input', update);
    document.getElementById('reset').onclick = () => { clear(); update(); query.focus(); };
    document.getElementById('expand').onclick = () => sections.forEach(section => section.open = true);
    document.getElementById('collapse').onclick = () => sections.forEach(section => section.open = false);

    function button(container, action) {
        const control = document.createElement('button');
        control.type = 'button';
        control.className = 'link-button';
        if (container.tagName === 'TH') control.setAttribute('aria-label', container.textContent.trim());
        control.append(...container.childNodes);
        control.onclick = action;
        container.append(control);
    }
    for (const card of all('[data-filter]')) {
        const { filter, value } = card.dataset;
        const field = fields.get(filter);
        if (filter !== 'all' && (!field || !options.get(filter).has(value))) continue;
        button(card, () => {
            clear();
            if (field) field.value = value;
            update();
            tools.scrollIntoView({ block: 'nearest' });
        });
    }
    for (const table of all('table[data-grid]')) {
        const headers = all('thead th', table);
        const body = table.tBodies[0];
        headers.forEach((header, index) => button(header, () => {
            const direction = header.getAttribute('aria-sort') === 'ascending' ? -1 : 1;
            for (const h of headers) h.removeAttribute('aria-sort');
            header.setAttribute('aria-sort', direction === 1 ? 'ascending' : 'descending');
            const value = row => row.cells[index].dataset.sort ?? row.cells[index].textContent.trim();
            const sorted = Array.from(body.rows, row => ({ row, key: value(row) }));
            sorted.sort((a, b) => direction * collator.compare(a.key, b.key));
            for (const { row } of sorted) body.append(row);
        }));
    }
    let closed = [];
    window.addEventListener('beforeprint', () => {
        closed = sections.filter(section => !section.open);
        closed.forEach(section => section.open = true);
    });
    window.addEventListener('afterprint', () => closed.forEach(section => section.open = false));
    update();
    tools.hidden = false;
})();
