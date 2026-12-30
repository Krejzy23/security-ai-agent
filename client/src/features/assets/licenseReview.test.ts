import {expect,it} from "vitest";
import type {Component} from "@appsec/shared";
import {compareDependencies,licenseStatus} from "./licenseReview";

function component(name:string,version:string,licenses:string[]=[]):Component {
  return {name,version,direct:true,instances:1,licenses,missing:!licenses.length,unrecognized:false,matches:[]};
}
it("does not grant a clean license status to missing, mixed or unsupported declarations",()=>{
  expect(licenseStatus(component('a','1'))).toBe('Unknown');
  expect(licenseStatus(component('a','1',['MIT','ISC']))).toBe('Conflict');
  expect(licenseStatus(component('a','1',['GPL-3.0-only']))).toBe('Copyleft');
  expect(licenseStatus({...component('a','1',['MIT']),unrecognized:true})).toBe('Review');
  expect(licenseStatus(component('a','1',['MIT']))).toBe('Declared');
});
it("compares sets of versions per package without treating reordering as a change",()=>{
 const before=[component('a','1'),component('a','2'),component('b','1')];
 expect(compareDependencies(before.slice().reverse(),before)).toEqual([]);
 expect(compareDependencies([component('a','2'),component('c','3')],before)).toEqual([
   {name:'a',from:'1, 2',to:'2',kind:'Version changed'},
   {name:'c',from:'',to:'3',kind:'Added'},
   {name:'b',from:'1',to:'',kind:'Removed'},
 ]);
});
