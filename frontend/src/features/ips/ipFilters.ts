import { IP_CATEGORIES, IP_LISTS, IP_SORTS, IP_SOURCES, type IpSort, isOneOf } from '@hipe/shared/constants.ts';
import type { IpQueryFilters } from '@hipe/shared/types/api.types.ts';
import { useCallback, useMemo } from 'react';
import { useSearchParams } from 'react-router';

// The filters of the IP list live in the address (?list=blacklist&page=2…): a view can be bookmarked and shared,
// and the browser's back button undoes a filter change.

export const PAGE_SIZES = [20, 50, 100] as const;
const DEFAULT_PAGE_SIZE = 50;

export interface IpFilterState {
  list?: string;
  source?: string;
  category?: string;
  version?: string;
  active?: string;
  search?: string;
  sort: IpSort;
  page: number;
  limit: number;
}

// Values outside the vocabularies are ignored rather than sent to the API.
function read(params: URLSearchParams): IpFilterState {
  const pick = (name: string, values: readonly (string | number)[]) => {
    const value = params.get(name);
    return value !== null && values.map(String).includes(value) ? value : undefined;
  };
  const sort = params.get('sort');
  const limit = Number(params.get('limit'));
  return {
    list: pick('list', IP_LISTS),
    source: pick('source', IP_SOURCES),
    category: pick('category', IP_CATEGORIES),
    version: pick('version', ['4', '6']),
    active: pick('active', ['true', 'false']),
    search: params.get('search')?.trim() || undefined,
    sort: isOneOf(IP_SORTS, sort) ? sort : 'newest',
    page: Math.max(1, Number(params.get('page')) || 1),
    limit: isOneOf(PAGE_SIZES, limit) ? limit : DEFAULT_PAGE_SIZE,
  };
}

export function useIpFilters() {
  const [params, setParams] = useSearchParams();
  const filters = useMemo(() => read(params), [params]);

  // Any change other than the page goes back to page 1.
  const update = useCallback(
    (changes: Partial<IpFilterState>) => {
      setParams(
        (current) => {
          const next = new URLSearchParams(current);
          for (const [key, value] of Object.entries(changes)) {
            if (value === undefined || value === '') next.delete(key);
            else next.set(key, String(value));
          }
          if (!('page' in changes)) next.delete('page');
          return next;
        },
        { replace: 'search' in changes } // typing in the search box does not flood the history
      );
    },
    [setParams]
  );

  const reset = useCallback(() => setParams(new URLSearchParams()), [setParams]);

  const active = ['list', 'source', 'category', 'version', 'active', 'search'].some(
    (key) => filters[key as keyof IpFilterState] !== undefined
  );

  // What the API receives (the filters of a bulk change exclude paging and sorting).
  const query: Partial<IpQueryFilters> = {
    list: filters.list,
    source: filters.source,
    category: filters.category,
    version: filters.version,
    active: filters.active,
    search: filters.search,
    sort: filters.sort,
    page: String(filters.page),
    limit: String(filters.limit),
  };
  const { page: _page, limit: _limit, sort: _sort, ...target } = query;

  return { filters, update, reset, active, query, target };
}
