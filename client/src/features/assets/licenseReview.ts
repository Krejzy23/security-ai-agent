import type { Component } from '@appsec/shared';

export function licenseStatus(item:Component) {
  if(item.licenses.length>1) return 'Conflict';
  if(item.unrecognized || (item.missing && item.licenses.length)) return 'Review';
  if(item.missing || !item.licenses.length) return 'Unknown';
  if(/^(?:A?GPL-|LGPL-|MPL-|EPL-|EUPL-)/.test(item.licenses[0]!)) return 'Copyleft';
  return 'Declared';
}

export function compareDependencies(current:Component[], previous:Component[]) {
  function index(rows:Component[]){
    const versions=new Map<string,string[]>();
    for(const row of rows){
      const list=versions.get(row.name)??[];
      list.push(row.version);
      versions.set(row.name,list);
    }
    return versions;
  }
  const before=index(previous);
  const after=index(current);
  const changes:{name:string;kind:string;from:string;to:string}[]=[];
  for(const name of new Set([...after.keys(),...before.keys()])){
    const from=before.get(name)?.sort().join(', ')??'';
    const to=after.get(name)?.sort().join(', ')??'';
    if(from!==to) changes.push({name,from,to,kind:!from?'Added':!to?'Removed':'Version changed'});
  }
  return changes;
}
