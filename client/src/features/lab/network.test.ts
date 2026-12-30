import {expect,it} from "vitest";
import {networkInputSchema,hostSchema} from "@appsec/shared";
import {compareNetwork,importHar,summarizeNetwork} from "./network";

function entry(url:string,status=200,time=20,bodySize=500){
  return {
    request:{url,method:"GET",cookies:[{value:"HAR_PRIVATE"}],headers:[{name:"Authorization",value:"HAR_PRIVATE"}],
      queryString:[{name:"token",value:"HAR_PRIVATE"}],postData:{text:"HAR_PRIVATE"}},
    response:{status,bodySize,content:{text:"HAR_PRIVATE"},headers:[{value:"HAR_PRIVATE"}]},
    time,serverIPAddress:"192.0.2.1",pageref:"HAR_PRIVATE",
  };
}
function read(...entries:unknown[]){
  return importHar(JSON.stringify({log:{version:"1.2",entries,creator:{name:"HAR_PRIVATE"}}}));
}
it("drops sensitive data, normalizes hosts and never keeps paths or userinfo",()=>{
  const data=read(entry("https://EXAMPLE.org:9443/HAR_PRIVATE?key=HAR_PRIVATE#HAR_PRIVATE"),
    entry("https://example.org/next"),entry("https://user:pass@example.org/"),entry("file:///private"),
    entry("https://token-private.example.org/"),entry("data:text/plain,secret"));
  expect(data).toEqual({primary:0,hosts:["example.org"],rows:[[0,"GET",200,20,500],[0,"GET",200,20,500]],ignored:4});
  expect(JSON.stringify(data)).not.toContain("HAR_PRIVATE");
});
it("handles unknown values, failed connections, status families and slow calls",()=>{
  const data=read(entry("https://a.example",404,3.8,0),entry("https://b.example",503,100),
    entry("http://localhost:3000",0,-1,-1),null,entry("https://a.example",700));
  const result=summarizeNetwork(data);
  expect(result).toMatchObject({clientErrors:1,serverErrors:1,noResponse:1,otherHosts:2,bytes:500});
  expect(result.slowest.map(row=>row.time)).toEqual([100,4]);
  expect(result.requests[2]).toMatchObject({time:null,size:null});
  expect(data.ignored).toBe(2);
});
it("compares hostnames independently of dictionary indexes and preserves direction",()=>{
  const a=read(entry("https://a.example"),entry("https://old.example",501));
  const b=read(entry("https://new.example"),entry("https://a.example",404),entry("https://a.example"));
  expect(compareNetwork(a,b)).toMatchObject({requests:1,clientErrors:1,serverErrors:-1,changes:[
    {host:"a.example",state:"Shared",from:1,to:2,errors:1},
    {host:"new.example",state:"New",from:0,to:1},
    {host:"old.example",state:"Removed",from:1,to:0},
  ]});
  expect(compareNetwork(a,a).changes.every(change=>change.state==="Shared")).toBe(true);
});
it("rejects malformed or oversized reports without reflecting their content",()=>{
  expect(()=>importHar("{HAR_PRIVATE")).toThrow(/HAR/);
  expect(()=>read()).toThrow();
  expect(()=>read(...Array(5001).fill(null))).toThrow();
  expect(()=>read(...Array.from({length:201},(_,i)=>entry("https://asset"+i+".example")))).toThrow();
});
it("rejects extra metadata, invalid references, non-canonical hosts and arbitrary verbs",()=>{
  const data=read(entry("https://example.org/"));
  for(const payload of [{...data,extra:"abc"},{...data,primary:1},{...data,hosts:["example.org","other.example"]},
    {...data,rows:[[1,"GET",200,1,1]]},{...data,rows:[[0,"PRIVATE",200,1,1]]}]){
    expect(networkInputSchema.safeParse(payload).success).toBe(false);
  }
  for(const host of ["..","invalid.host/path","host?secret","name@host","host:8080","host#key","-bad.example","abc..test"]){
    expect(hostSchema.safeParse(host).success).toBe(false);
  }
});
