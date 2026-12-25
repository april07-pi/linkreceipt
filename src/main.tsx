import {createRoot} from 'react-dom/client';
import {registerSW} from 'virtual:pwa-register';
import App from './App.tsx';
import './index.css';

// Register service worker silently so the app stays usable completely offline.
registerSW({immediate: true});

createRoot(document.getElementById('root')!).render(<App />);
