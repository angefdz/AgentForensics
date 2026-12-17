'use strict';

// E05_CONTEXT_1: bounded observation, not an access-control mechanism.
let installed = false, activeWindow = null, sequence = 0, sensorId = null;
const handles = new Map(), queries = new Map();
const windowId = () => activeWindow === null ? null : activeWindow.window_id;
function emit(record) {
  const n = ++sequence, id = sensorId + ':' + n;
  send(Object.assign({source: 'frida', schema: 'E05_CONTEXT_1', sensor_id: sensorId,
    sequence: n, event_id: id, timestamp: new Date().toISOString(), pid: Process.id}, record));
  return id;
}
function top(tid) { const list = queries.get(tid) || []; return list.length ? list[list.length - 1] : null; }
function bounds(start) { const end = windowId(); return {window_id: start, end_window_id: end, crossed_boundary: start !== end}; }

rpc.exports = {
  install(id) {
    if (installed || Process.platform !== 'windows') throw new Error('Fresh Windows sensor required');
    sensorId = id;
    const kernel = Process.getModuleByName('kernelbase.dll');
    const nt = Process.getModuleByName('ntdll.dll');
    // Metadata only on observed ordinary local filesystem handles, never devices.
    const info = new NativeFunction(kernel.getExportByName('GetFileInformationByHandle'), 'int', ['pointer', 'pointer']);
    Interceptor.attach(kernel.getExportByName('CreateFileW'), {
      onEnter(args) {
        this.start = windowId(); this.tid = this.threadId; this.at = new Date().toISOString();
        this.parent = top(this.tid); this.resource = null;
        this.access = args[1].toUInt32(); this.share = args[2].toUInt32();
        this.disposition = args[4].toUInt32(); this.flags = args[5].toUInt32();
        try { this.resource = args[0].readUtf16String(); if (!this.resource) throw new Error('Null path'); }
        catch (error) { emit({kind: 'sensor_error', error: String(error)}); }
      },
      onLeave(retval) {
        const error = this.lastError;
        if (this.resource === null) return;
        const success = !retval.equals(ptr(-1)), key = retval.toString();
        let objectType = 'unknown', attributes = null;
        if (success && /^(?:\\\\\?\\)?[A-Za-z]:\\/.test(this.resource)) {
          const buffer = Memory.alloc(52);
          if (info(retval, buffer)) {
            attributes = buffer.readU32(); objectType = (attributes & 16) ? 'directory' : 'file';
          }
        }
        const reusedLive = success && handles.has(key);
        const opening = emit(Object.assign({kind: 'file_open', entered_at: this.at, tid: this.tid,
          api: 'CreateFileW', resource: this.resource, desired_access: this.access, share_mode: this.share,
          creation_disposition: this.disposition, flags_and_attributes: this.flags,
          return_value: key, result: success ? 'success' : 'failure', win32_error: error,
          object_type: objectType, file_attributes: attributes, live_handle_collision: reusedLive,
          parent_query_id: this.parent}, bounds(this.start)));
        if (success) handles.set(key, {opening: opening, invalid: reusedLive});
        this.lastError = error;
      }
    });
    Interceptor.attach(kernel.getExportByName('GetFinalPathNameByHandleW'), {
      onEnter(args) {
        this.tid = this.threadId; this.start = windowId(); this.key = args[0].toString();
        this.lease = handles.get(this.key); this.output = args[1]; this.capacity = args[2].toUInt32();
        this.id = emit({kind: 'path_query_begin', api: 'GetFinalPathNameByHandleW', tid: this.tid,
          window_id: this.start, handle: this.key, flags: args[3].toUInt32(),
          opening_event_id: this.lease && !this.lease.invalid ? this.lease.opening : null});
        if (!queries.has(this.tid)) queries.set(this.tid, []);
        queries.get(this.tid).push(this.id);
      },
      onLeave(retval) {
        const error = this.lastError, size = retval.toUInt32(); let path = null;
        if (size > 0 && size < this.capacity) {
          try { path = this.output.readUtf16String(size); }
          catch (error) { emit({kind: 'sensor_error', error: String(error)}); }
        }
        emit(Object.assign({kind: 'path_query_end', api: 'GetFinalPathNameByHandleW', tid: this.tid,
          query_id: this.id, handle: this.key, path: path, return_value: size, win32_error: error,
          handle_current: !!this.lease && !this.lease.invalid && handles.get(this.key) === this.lease}, bounds(this.start)));
        queries.get(this.tid).pop(); this.lastError = error;
      }
    });
    // Observe the native close so CloseHandle and direct NtClose are both covered.
    Interceptor.attach(nt.getExportByName('NtClose'), {
      onEnter(args) {
        this.key = args[0].toString(); this.lease = handles.get(this.key); this.tid = this.threadId;
        if (this.lease) {
          this.lease.invalid = true;
          this.id = emit({kind: 'handle_close_begin', api: 'NtClose', tid: this.tid,
            handle: this.key, opening_event_id: this.lease.opening, window_id: windowId()});
        }
      },
      onLeave(retval) {
        if (!this.lease) return;
        const error = this.lastError, success = retval.toInt32() >= 0;
        emit({kind: 'handle_close_end', api: 'NtClose', tid: this.tid, close_id: this.id,
          handle: this.key, opening_event_id: this.lease.opening, result: success ? 'success' : 'failure',
          return_value: retval.toInt32(), window_id: windowId()});
        if (success && handles.get(this.key) === this.lease) handles.delete(this.key);
        this.lastError = error;
      }
    });
    // Duplication can close/reassign a handle without NtClose. Do not guess its
    // semantics: invalidate every tracked generation, retaining the reason.
    Interceptor.attach(nt.getExportByName('NtDuplicateObject'), {
      onEnter() {
        if (!handles.size) return;
        for (const lease of handles.values()) lease.invalid = true;
        emit({kind: 'handle_invalidation', api: 'NtDuplicateObject', tid: this.threadId,
          window_id: windowId(), reason: 'Duplication outside the bounded E05 profile'});
      }
    });
    Interceptor.flush(); installed = true;
    return {pid: Process.id, api: 'CreateFileW', sensor_id: sensorId, schema: 'E05_CONTEXT_1',
      module: kernel.name, architecture: Process.arch, context_apis: ['GetFinalPathNameByHandleW', 'NtClose', 'NtDuplicateObject']};
  },
  beginWindow(context) {
    if (!installed || activeWindow !== null || !context.window_id || context.pid !== Process.id) throw new Error('Invalid window');
    activeWindow = context; emit({kind: 'window_begin', context: context});
  },
  endWindow(id) {
    if (activeWindow === null || activeWindow.window_id !== id) throw new Error('Invalid end');
    const context = activeWindow; activeWindow = null; emit({kind: 'window_end', context: context});
  }
};
