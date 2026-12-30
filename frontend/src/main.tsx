import React from 'react';
import ReactDOM from 'react-dom/client';
import { BrowserRouter } from 'react-router-dom';
import { applyMode, Mode, setThemeClass, Theme } from '@cloudscape-design/global-styles';
import '@cloudscape-design/global-styles/index.css';
import './styles.css';
import { ConsoleProvider } from './state/ConsoleContext';
import App from './App';

setThemeClass(Theme.VisualRefresh);
const initialTheme = localStorage.getItem('sim-theme');
applyMode(initialTheme === 'light' ? Mode.Light : Mode.Dark);

ReactDOM.createRoot(document.getElementById('root')!).render(
  <React.StrictMode>
    <BrowserRouter>
      <ConsoleProvider>
        <App />
      </ConsoleProvider>
    </BrowserRouter>
  </React.StrictMode>
);
