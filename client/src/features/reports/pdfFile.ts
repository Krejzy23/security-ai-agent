// A4 image-only PDF. All pages come from the same local canvas renderer as
// the preview. Document objects, dimensions and filenames never use report text.
export async function assemblePdf(count:number, image:(page:number)=>Promise<Uint8Array>) {
  if (!Number.isInteger(count) || count<1 || count>500) throw new Error("Page limit exceeded");
  const parts:BlobPart[]=[];
  const offsets=[0];
  let length=0;
  const encoder=new TextEncoder();
  function write(value:string|Uint8Array) {
    const bytes=typeof value==="string"?encoder.encode(value):value;
    length+=bytes.byteLength;
    if(length>100*1024*1024)throw new Error("PDF exceeds 100 MiB. Narrow the report scope.");
    parts.push(bytes as BlobPart);
  }
  function object(id:number,body:string) {
    offsets[id]=length;
    write(id+" 0 obj\n"+body+"\nendobj\n");
  }
  write("%PDF-1.4\n%âãÏÓ\n");
  object(1,"<< /Type /Catalog /Pages 2 0 R >>");
  const kids=Array.from({length:count},(_,i)=>(3+i*3)+" 0 R").join(" ");
  object(2,`<< /Type /Pages /Count ${count} /Kids [${kids}] >>`);
  for(let page=0;page<count;page++){
    const jpeg=await image(page);
    if(jpeg[0]!==255 || jpeg[1]!==216) throw new Error("JPEG encoding unavailable");
    const id=3+page*3;
    object(id,`<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /XObject << /PageImage ${id+2} 0 R >> >> /Contents ${id+1} 0 R >>`);
    const commands="q 595 0 0 842 0 0 cm /PageImage Do Q";
    object(id+1,`<< /Length ${commands.length} >>\nstream\n${commands}\nendstream`);
    offsets[id+2]=length;
    write(`${id+2} 0 obj\n<< /Type /XObject /Subtype /Image /Width 1190 /Height 1684 /ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /DCTDecode /Length ${jpeg.byteLength} >>\nstream\n`);
    write(jpeg);
    write("\nendstream\nendobj\n");
  }
  const xref=length;
  write(`xref\n0 ${offsets.length}\n0000000000 65535 f \n`);
  for(const offset of offsets.slice(1)) write(String(offset).padStart(10,"0")+" 00000 n \n");
  write(`trailer\n<< /Size ${offsets.length} /Root 1 0 R >>\nstartxref\n${xref}\n%%EOF\n`);
  return new Blob(parts,{type:"application/pdf"});
}
