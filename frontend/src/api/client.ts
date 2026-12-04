import { API_BASE_PATH } from '@hipe/shared/constants.ts';
import axios from 'axios';

// The API is on the same origin: the browser sends the session cookie by itself.
const apiClient = axios.create({ baseURL: API_BASE_PATH });

// A 401 means the session ended (expired, signed out elsewhere, account disabled): the sign-in screen takes over.
const unauthenticatedListeners = new Set<() => void>();

export function onUnauthenticated(listener: () => void): () => void {
  unauthenticatedListeners.add(listener);
  return () => unauthenticatedListeners.delete(listener);
}

apiClient.interceptors.response.use(undefined, (error) => {
  if (error?.response?.status === 401) {
    for (const listener of unauthenticatedListeners) listener();
  }
  return Promise.reject(error);
});

export default apiClient;
