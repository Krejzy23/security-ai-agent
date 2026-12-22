import { Resolver } from 'node:dns/promises';
import { request } from 'node:https';
import { isIPv4 } from 'node:net';
import { checkServerIdentity } from 'node:tls';
import { remoteZapUrlSchema } from '@appsec/shared';
import { InputError } from '../projects/source.js';

const MAX_BODY_BYTES = 512 * 1024;
const requestHeaders = { 'User-Agent': 'AppSec-Authorized-Passive-Audit/1.0', Accept: '*/*', 'Accept-Encoding': 'identity' };

// Only globally routable IPv4 addresses are permitted. DNS answers are pinned to
// the TLS connection, so a later DNS change cannot redirect it to a private service.
export function isPublicIpv4(address: string) {
  if (!isIPv4(address)) return false;
  const [a, b, c] = address.split('.').map(Number) as [number, number, number, number];
  return !(a === 0 || a === 10 || a === 127 || a >= 224 ||
    (a === 100 && b >= 64 && b <= 127) || (a === 169 && b === 254) ||
    (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) ||
    (a === 192 && b === 0 && (c === 0 || c === 2)) ||
    (a === 192 && b === 88 && c === 99) ||
    (a === 198 && (b === 18 || b === 19 || (b === 51 && c === 100))) ||
    (a === 203 && b === 0 && c === 113));
}

export function selectPublicAddress(addresses: string[]) {
  if (addresses.length === 0 || addresses.length > 32 || addresses.some(address => !isPublicIpv4(address))) {
    throw new InputError('REMOTE_ZAP_ADDRESS', 'Target must resolve exclusively to public IPv4 addresses', 400);
  }
  return addresses[0]!;
}

type CapturedResponse = { status: number; statusText: string; httpVersion: string; headers: { name: string; value: string }[]; body: Buffer; duration: number };

export async function capturePublicResponse(target: string, cancellation: AbortSignal): Promise<CapturedResponse> {
  const url = new URL(remoteZapUrlSchema.parse(target));
  const signal = AbortSignal.any([cancellation, AbortSignal.timeout(20000)]);
  signal.throwIfAborted();
  const resolver = new Resolver({ timeout: 3000, tries: 1 });
  const cancel = () => resolver.cancel();
  signal.addEventListener('abort', cancel, { once: true });
  let address: string;
  try {
    address = selectPublicAddress(await resolver.resolve4(url.hostname));
  } catch (error) {
    if (error instanceof InputError) throw error;
    throw new InputError('REMOTE_ZAP_DNS', 'Unable to resolve the public test hostname');
  } finally { signal.removeEventListener('abort', cancel); }
  signal.throwIfAborted();
  const started = Date.now();
  return new Promise((resolve, reject) => {
    const req = request({
      hostname: address, port: 443, path: url.pathname, method: 'GET', agent: false, signal,
      servername: url.hostname, rejectUnauthorized: true, checkServerIdentity: (_hostname, cert) => checkServerIdentity(url.hostname, cert),
      headers: { Host: url.hostname, ...requestHeaders }, maxHeaderSize: 16384,
    }, response => {
      const status = response.statusCode ?? 0;
      const encoding = response.headers['content-encoding'];
      if (status < 200 || status > 599 || (encoding && encoding !== 'identity')) {
        response.destroy();
        reject(new InputError('REMOTE_ZAP_RESPONSE', 'Unsupported HTTPS response or content encoding'));
        return;
      }
      const chunks: Buffer[] = [];
      let size = 0;
      response.on('data', (chunk: Buffer) => {
        size += chunk.length;
        if (size > MAX_BODY_BYTES) {
          response.destroy();
          reject(new InputError('REMOTE_ZAP_LIMIT', 'Test response exceeded 512 KiB'));
          return;
        }
        chunks.push(chunk);
      });
      response.on('error', () => reject(new InputError('REMOTE_ZAP_RESPONSE', 'Unable to capture complete HTTPS response')));
      response.on('end', () => {
        if (!response.complete) { reject(new InputError('REMOTE_ZAP_RESPONSE', 'Incomplete HTTPS response')); return; }
        const headers = [];
        for (let i = 0; i < response.rawHeaders.length; i += 2) {
          headers.push({ name: response.rawHeaders[i]!, value: response.rawHeaders[i + 1]! });
        }
        resolve({ status, statusText: response.statusMessage ?? '', httpVersion: 'HTTP/' + response.httpVersion,
          headers, body: Buffer.concat(chunks), duration: Date.now() - started });
      });
    });
    req.on('error', () => reject(new InputError('REMOTE_ZAP_HTTPS', 'Public HTTPS request failed or timed out')));
    req.end();
  });
}

export function responseHar(target: string, response: CapturedResponse) {
  const mimeType = response.headers.find(header => header.name.toLowerCase() === 'content-type')?.value ?? 'application/octet-stream';
  const headers = [{ name: 'Host', value: new URL(target).hostname }, ...Object.entries(requestHeaders).map(([name, value]) => ({ name, value }))];
  return JSON.stringify({ log: { version: '1.2', creator: { name: 'AppSec', version: '1.0' }, entries: [{
    startedDateTime: new Date().toISOString(), time: response.duration,
    request: { method: 'GET', url: target, httpVersion: 'HTTP/1.1', headers, queryString: [], cookies: [], headersSize: -1, bodySize: 0 },
    response: { status: response.status, statusText: response.statusText, httpVersion: response.httpVersion,
      headers: response.headers, cookies: [], content: { size: response.body.length, mimeType, text: response.body.toString('base64'), encoding: 'base64' },
      redirectURL: '', headersSize: -1, bodySize: response.body.length },
    cache: {}, timings: { send: 0, wait: response.duration, receive: 0 },
  }] } });
}
