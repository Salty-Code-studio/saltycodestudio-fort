/**
 * Request validation at the trust boundary.
 *
 * Every piece of client-controlled input (body, query, params) is parsed with a
 * zod schema BEFORE it reaches a handler. zod's `.strict()` schemas reject
 * unknown keys (mass-assignment / over-posting defense). Parsed+coerced values
 * replace the raw input, so handlers only ever see validated data.
 *
 * "Never trust client input. Validate at trust boundaries." OWASP A03 Injection,
 * API3:2023 Broken Object Property Level Authorization.
 */
import type { Request, Response, NextFunction } from 'express';
import { ZodError, type ZodTypeAny, z } from 'zod';
import { badRequest } from '../utils/errors';

interface Schemas {
  body?: ZodTypeAny;
  query?: ZodTypeAny;
  params?: ZodTypeAny;
}

function formatZodIssues(err: ZodError): Array<{ path: string; message: string }> {
  return err.issues.map((i) => ({ path: i.path.join('.'), message: i.message }));
}

export const validate =
  (schemas: Schemas) =>
  (req: Request, _res: Response, next: NextFunction): void => {
    try {
      if (schemas.params) req.params = schemas.params.parse(req.params);
      if (schemas.query) {
        // req.query is a getter on Express 4 in some setups; assign defensively.
        const parsedQuery = schemas.query.parse(req.query);
        Object.defineProperty(req, 'query', { value: parsedQuery, configurable: true });
      }
      if (schemas.body) req.body = schemas.body.parse(req.body);
      next();
    } catch (err) {
      if (err instanceof ZodError) {
        // Return only field-level messages — never the raw input back to the
        // client (avoids reflecting attacker payloads).
        next(badRequest('Request validation failed', formatZodIssues(err)));
        return;
      }
      next(err);
    }
  };

export { z };
