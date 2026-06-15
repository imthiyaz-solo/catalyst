import { NextResponse } from 'next/server';
import { anonymousSignIn, auth, clearAnonymousSession, getAnonymousSession } from '~/auth';

import { type ProxyFactory } from './compose-proxies';

function isProtectedRoute(pathname: string) {
  return /^\/([a-z]{2}\/)?account(\/.*)?$/i.test(pathname);
}

function redirectToLogin(url: string) {
  return NextResponse.redirect(new URL('/login', url), { status: 302 });
}

export const withAuth: ProxyFactory = (next) => {
  return async (request, event) => {
    return auth(async (req) => {
      const anonymousSession = await getAnonymousSession();
      const isProtected = isProtectedRoute(req.nextUrl.pathname);
      const isGetRequest = req.method === 'GET';

      // Create the anonymous session if it doesn't exist
      if (!req.auth && !anonymousSession) {
        await anonymousSignIn();
      }

      // If the user is authenticated and there is an anonymous session, clear the anonymous session
      if (req.auth && anonymousSession) {
        await clearAnonymousSession();
      }

      if (!req.auth) {
        if (isProtected && isGetRequest) {
          return redirectToLogin(req.url);
        }

        return next(req, event);
      }

      const { customerAccessToken } = req.auth.user ?? {};

      if (isProtected && isGetRequest && !customerAccessToken) {
        return redirectToLogin(req.url);
      }

      // Continue the proxy chain
      return next(req, event);
    })(request, event);
  };
};
