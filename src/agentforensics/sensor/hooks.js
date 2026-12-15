'use strict';

// Observation only: never replace arguments, return values, or last-error.
let installed = false;
let activeWindow = null;
let sequence = 0;
let sensorId = null;

function emit(record) {
  const number = ++sequence;
  send(Object.assign({source: 'frida', sensor_id: sensorId, sequence: number,
                      event_id: sensorId + ':' + number,
                      timestamp: new Date().toISOString(), pid: Process.id}, record));
}

rpc.exports = {
  install(id) {
    if (installed) throw new Error('Hooks already installed');
    if (Process.platform !== 'windows') throw new Error('Windows required');
    sensorId = id || (Process.id + '-' + Date.now());
    const module = Process.getModuleByName('kernelbase.dll');
    const address = module.getExportByName('CreateFileW');
    Interceptor.attach(address, {
      onEnter(args) {
        this.resource = null;
        this.windowId = activeWindow === null ? null : activeWindow.window_id;
        this.enteredAt = new Date().toISOString();
        this.tid = this.threadId;
        this.access = args[1].toUInt32();
        this.disposition = args[4].toUInt32();
        this.flags = args[5].toUInt32();
        try {
          this.resource = args[0].readUtf16String();
          if (this.resource === null) throw new Error('Null pathname');
        } catch (error) {
          emit({kind: 'sensor_error', error: 'Unreadable CreateFileW path: ' + error});
        }
      },
      onLeave(retval) {
        const lastError = this.lastError;
        if (this.resource === null) return;
        const endWindow = activeWindow === null ? null : activeWindow.window_id;
        emit({kind: 'file_open', entered_at: this.enteredAt, tid: this.tid,
              api: 'CreateFileW', resource: this.resource,
              desired_access: this.access, creation_disposition: this.disposition,
              flags_and_attributes: this.flags, return_value: retval.toString(),
              result: retval.equals(ptr(-1)) ? 'failure' : 'success',
              win32_error: lastError, window_id: this.windowId,
              end_window_id: endWindow, crossed_boundary: this.windowId !== endWindow});
      }
    });
    Interceptor.flush();
    installed = true;
    return {pid: Process.id, api: 'CreateFileW', module: module.name,
            address: address.toString(), architecture: Process.arch, sensor_id: sensorId};
  },
  beginWindow(context) {
    if (!installed || activeWindow !== null) throw new Error('Invalid begin window');
    if (!context.window_id || context.pid !== Process.id) throw new Error('Invalid context');
    activeWindow = context;
    emit({kind: 'window_begin', context: context});
  },
  endWindow(id) {
    if (activeWindow === null || activeWindow.window_id !== id) throw new Error('Invalid end window');
    const context = activeWindow;
    activeWindow = null;
    emit({kind: 'window_end', context: context});
  },
  barrier() {
    emit({kind: 'barrier'});
  }
};
