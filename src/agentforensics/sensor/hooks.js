'use strict';

// Observation only: no argument, return-value, or last-error replacement.
let installed = false;
rpc.exports = {
  install() {
    if (installed) throw new Error('Hooks already installed');
    if (Process.platform !== 'windows') throw new Error('Windows required');
    const module = Process.getModuleByName('kernelbase.dll');
    const address = module.getExportByName('CreateFileW');
    Interceptor.attach(address, {
      onEnter(args) {
        this.resource = null;
        try {
          this.resource = args[0].readUtf16String();
        } catch (error) {
          send({kind: 'sensor_error', error: 'Unreadable CreateFileW path: ' + error});
        }
        this.tid = this.threadId;
      },
      onLeave(retval) {
        const lastError = this.lastError;
        if (this.resource === null) return;
        send({
          kind: 'file_open', source: 'frida',
          timestamp: new Date().toISOString(), pid: Process.id, tid: this.tid,
          api: 'CreateFileW', resource: this.resource,
          return_value: retval.toString(),
          result: retval.equals(ptr(-1)) ? 'failure' : 'success',
          win32_error: lastError
        });
      }
    });
    Interceptor.flush();
    installed = true;
    return {pid: Process.id, api: 'CreateFileW', module: module.name,
            address: address.toString(), architecture: Process.arch};
  },
  barrier() {
    // The host waits for this message, not merely for the RPC return value.
    send({kind: 'barrier'});
  }
};
