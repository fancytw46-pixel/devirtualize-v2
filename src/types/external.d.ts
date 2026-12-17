declare module 'luaparse' {
  export function parse(
    code: string,
    options?: {
      luaVersion?: '5.1' | '5.2' | '5.3' | 'LuaJIT';
      ranges?: boolean;
      locations?: boolean;
      comments?: boolean;
      scope?: boolean;
    }
  ): any;
  export const version: string;
}

declare module 'fengari' {
  export const lua: any;
  export const lauxlib: any;
  export const lualib: any;
  export function to_luastring(str: string): Uint8Array;
  export function to_jsstring(arr: Uint8Array): string;
}
