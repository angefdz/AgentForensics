import {defineConfig} from 'vitest/config';
import react from '@vitejs/plugin-react';
export default defineConfig({base:'./',plugins:[react()],server:{host:'127.0.0.1',fs:{strict:true}},test:{environment:'jsdom',setupFiles:['./src/test-setup.ts']}});
