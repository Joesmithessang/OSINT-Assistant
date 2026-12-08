/* Read-only source scope. Credentials belong exclusively to the API keys dialog. */
const SourceDirectory = {
  render(parent, sources) {
    parent.replaceChildren();
    const groups = new Map();
    for (const source of sources) {
      if (!groups.has(source.group)) {
        const section = document.createElement('section'); section.className = 'source-directory-group';
        const title = document.createElement('h3'); title.textContent = source.group;
        section.append(title); parent.append(section); groups.set(source.group, section);
      }
      const row = document.createElement('article'); row.className = 'source-directory-row';
      const title = document.createElement('h4'); title.textContent = source.label;
      const meta = document.createElement('p'); meta.className = 'source-directory-meta';
      const types = source.kinds.map(kind => ({ip:'IP',url:'URL',domain:'Domain',hash:'File hash'}[kind]));
      meta.textContent = types.join(' · ') + ' — ' + [source.api && 'API', source.manual && 'Manual'].filter(Boolean).join(' + ');
      const description = document.createElement('p'); description.className = 'hint'; description.textContent = source.description;
      row.append(title,meta,description); groups.get(source.group).append(row);
    }
  }
};
