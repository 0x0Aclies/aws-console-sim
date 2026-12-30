import React, { useEffect, useMemo, useRef, useState } from 'react';
import Icon from '@cloudscape-design/components/icon';
import { useNavigate } from 'react-router-dom';
import { SERVICE_CATALOG, SERVICE_CATEGORIES, type ServiceDef } from '../constants/services';
import { useConsole } from '../state/ConsoleContext';
import ServiceIcon from './ServiceIcon';

type FilterMode = 'all' | 'recent' | 'favorites' | string;

export interface ServicesMenuProps {
  visible: boolean;
  topOffset: number;
  onClose: () => void;
}

export default function ServicesMenu({ visible, topOffset, onClose }: ServicesMenuProps) {
  const navigate = useNavigate();
  const { favorites, toggleFavorite, recentlyVisited } = useConsole();
  const [activeFilter, setActiveFilter] = useState<FilterMode>('all');
  const [query, setQuery] = useState('');
  const filterInputRef = useRef<HTMLInputElement | null>(null);

  useEffect(() => {
    if (!visible) return;
    setQuery('');
    const handleKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        e.preventDefault();
        onClose();
      }
    };
    window.addEventListener('keydown', handleKey);
    const t = setTimeout(() => filterInputRef.current?.focus(), 40);
    return () => {
      window.removeEventListener('keydown', handleKey);
      clearTimeout(t);
    };
  }, [visible, onClose]);

  const recentServices = useMemo(
    () =>
      recentlyVisited
        .map((id) => SERVICE_CATALOG.find((s) => s.id === id))
        .filter((s): s is ServiceDef => Boolean(s)),
    [recentlyVisited]
  );

  const favoriteServices = useMemo(
    () =>
      favorites
        .map((id) => SERVICE_CATALOG.find((s) => s.id === id))
        .filter((s): s is ServiceDef => Boolean(s)),
    [favorites]
  );

  const normalizedQ = query.trim().toLowerCase();

  const matchesQuery = (svc: ServiceDef) => {
    if (!normalizedQ) return true;
    return (
      svc.name.toLowerCase().includes(normalizedQ) ||
      svc.fullName.toLowerCase().includes(normalizedQ) ||
      svc.category.toLowerCase().includes(normalizedQ) ||
      svc.keywords.some((k) => k.toLowerCase().includes(normalizedQ))
    );
  };

  const groups: { title: string; items: ServiceDef[] }[] = useMemo(() => {
    if (activeFilter === 'recent') {
      const items = recentServices.filter(matchesQuery);
      return [{ title: 'Recently visited', items }];
    }
    if (activeFilter === 'favorites') {
      const items = favoriteServices.filter(matchesQuery);
      return [{ title: 'Favorites', items }];
    }
    if (activeFilter === 'all') {
      return SERVICE_CATEGORIES.map((cat) => ({
        title: cat,
        items: SERVICE_CATALOG.filter((s) => s.category === cat && matchesQuery(s)),
      })).filter((g) => g.items.length > 0);
    }
    return [
      {
        title: activeFilter,
        items: SERVICE_CATALOG.filter((s) => s.category === activeFilter && matchesQuery(s)),
      },
    ].filter((g) => g.items.length > 0);
  }, [activeFilter, normalizedQ, recentServices, favoriteServices]);

  const totalVisible = useMemo(
    () => groups.reduce((acc, g) => acc + g.items.length, 0),
    [groups]
  );

  if (!visible) return null;

  const headingLabel =
    activeFilter === 'all'
      ? 'All services'
      : activeFilter === 'recent'
      ? 'Recently visited'
      : activeFilter === 'favorites'
      ? 'Favorites'
      : activeFilter;

  const handleSelect = (svc: ServiceDef) => {
    navigate(svc.href);
    onClose();
  };

  return (
    <>
      <div
        className="sim-megamenu-backdrop"
        style={{ top: topOffset }}
        onClick={onClose}
        aria-hidden="true"
      />
      <div
        className="sim-megamenu-panel"
        style={{ top: topOffset, maxHeight: `calc(100vh - ${topOffset + 12}px)` }}
        data-testid="services-mega-menu"
        role="dialog"
        aria-label="AWS Services menu"
      >
        <nav className="sim-megamenu-sidebar" aria-label="Service categories">
          <button
            type="button"
            className={`sim-megamenu-nav-item ${activeFilter === 'all' ? 'is-active' : ''}`}
            onClick={() => setActiveFilter('all')}
          >
            <span>All services</span>
            <span className="sim-megamenu-count">{SERVICE_CATALOG.length}</span>
          </button>
          <button
            type="button"
            className={`sim-megamenu-nav-item ${activeFilter === 'recent' ? 'is-active' : ''}`}
            onClick={() => setActiveFilter('recent')}
          >
            <span>Recently visited</span>
            <span className="sim-megamenu-count">{recentServices.length}</span>
          </button>
          <button
            type="button"
            className={`sim-megamenu-nav-item ${activeFilter === 'favorites' ? 'is-active' : ''}`}
            onClick={() => setActiveFilter('favorites')}
          >
            <span>Favorites</span>
            <span className="sim-megamenu-count">{favoriteServices.length}</span>
          </button>
          {favoriteServices.length > 0 && (
            <div className="sim-megamenu-fav-chips" aria-label="Pinned favorites">
              {favoriteServices.slice(0, 8).map((svc) => (
                <button
                  type="button"
                  key={svc.id}
                  className="sim-megamenu-fav-chip"
                  onClick={() => handleSelect(svc)}
                >
                  <ServiceIcon serviceId={svc.id} category={svc.category} size={14} />
                  <span>{svc.name}</span>
                </button>
              ))}
            </div>
          )}
          <div className="sim-megamenu-divider" />
          <div className="sim-megamenu-section-label">Categories</div>
          {SERVICE_CATEGORIES.map((cat) => {
            const count = SERVICE_CATALOG.filter((s) => s.category === cat).length;
            return (
              <button
                type="button"
                key={cat}
                className={`sim-megamenu-nav-item ${activeFilter === cat ? 'is-active' : ''}`}
                onClick={() => setActiveFilter(cat)}
              >
                <span>{cat}</span>
                <span className="sim-megamenu-count">{count}</span>
              </button>
            );
          })}
        </nav>

        <div className="sim-megamenu-content">
          <div className="sim-megamenu-header">
            <div className="sim-megamenu-header-title">
              <span>{headingLabel}</span>
              <span className="sim-megamenu-header-count">({totalVisible})</span>
            </div>
            <div className="sim-megamenu-header-actions">
              <div className="sim-megamenu-filter-wrap">
                <Icon name="search" size="small" />
                <input
                  ref={filterInputRef}
                  type="text"
                  className="sim-megamenu-filter"
                  value={query}
                  onChange={(e) => setQuery(e.target.value)}
                  placeholder="Filter services..."
                  aria-label="Filter services in menu"
                />
              </div>
              <button
                type="button"
                className="sim-megamenu-close"
                onClick={onClose}
                aria-label="Close services menu"
                title="Close (Esc)"
              >
                <Icon name="close" />
              </button>
            </div>
          </div>

          <div className="sim-megamenu-scroll">
            {groups.length === 0 ? (
              <div className="sim-megamenu-empty">
                No services match your filter. Try selecting <strong>All services</strong> or clearing the search text.
              </div>
            ) : (
              <div className="sim-megamenu-groups">
                {groups.map((group) => (
                  <section key={group.title} className="sim-megamenu-group">
                    {activeFilter === 'all' && (
                      <h3 className="sim-megamenu-group-title">{group.title}</h3>
                    )}
                    <div className="sim-megamenu-grid">
                      {group.items.map((svc) => {
                        const isFav = favorites.includes(svc.id);
                        return (
                          <div key={svc.id} className="sim-megamenu-item">
                            <button
                              type="button"
                              className="sim-megamenu-item-btn"
                              onClick={() => handleSelect(svc)}
                            >
                              <ServiceIcon serviceId={svc.id} category={svc.category} size={28} />
                              <span className="sim-megamenu-item-text">
                                <span className="sim-megamenu-item-title-row">
                                  <span className="sim-megamenu-item-name">{svc.name}</span>
                                  {svc.global && svc.maturity !== 'preview' && (
                                    <span className="sim-megamenu-global">Global</span>
                                  )}
                                  {svc.maturity === 'preview' && (
                                    <span className="sim-preview-tag">Preview</span>
                                  )}
                                </span>
                                <span className="sim-megamenu-item-sub">{svc.fullName}</span>
                              </span>
                            </button>
                            {svc.maturity !== 'preview' && (
                              <button
                                type="button"
                                className={`sim-megamenu-star ${isFav ? 'is-fav' : ''}`}
                                aria-label={`Toggle favorite ${svc.name}`}
                                title={isFav ? `Remove ${svc.name} from favorites` : `Add ${svc.name} to favorites`}
                                onClick={(e) => {
                                  e.stopPropagation();
                                  toggleFavorite(svc.id);
                                }}
                              >
                                <Icon name={isFav ? 'star-filled' : 'star'} />
                              </button>
                            )}
                          </div>
                        );
                      })}
                    </div>
                  </section>
                ))}
              </div>
            )}
          </div>
        </div>
      </div>
    </>
  );
}
