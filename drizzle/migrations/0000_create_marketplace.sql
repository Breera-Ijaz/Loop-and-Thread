create type public.app_role as enum ('admin', 'seller', 'customer');
create type public.order_status as enum ('pending', 'processing', 'shipped', 'delivered', 'cancelled');

-- ---------- profiles ----------
create table public.profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  email text,
  full_name text not null default '',
  phone text,
  address_line text,
  city text,
  postal_code text,
  country text,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);
grant select on public.profiles to authenticated;
grant update (full_name, phone, address_line, city, postal_code, country, updated_at) on public.profiles to authenticated;
grant all on public.profiles to service_role;
alter table public.profiles enable row level security;

-- ---------- user_roles ----------
create table public.user_roles (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users(id) on delete cascade,
  role public.app_role not null,
  unique (user_id, role)
);
grant select on public.user_roles to authenticated;
grant all on public.user_roles to service_role;
alter table public.user_roles enable row level security;

create or replace function public.has_role(_user_id uuid, _role public.app_role)
returns boolean language sql stable security definer set search_path = public as $$
  select exists (select 1 from public.user_roles where user_id = _user_id and role = _role)
$$;
revoke execute on function public.has_role(uuid, public.app_role) from public, anon;
grant execute on function public.has_role(uuid, public.app_role) to authenticated, service_role;

create policy "Read own profile or admin" on public.profiles for select to authenticated
  using (id = (select auth.uid()) or (select public.has_role((select auth.uid()), 'admin')));
create policy "Update own profile" on public.profiles for update to authenticated
  using (id = (select auth.uid())) with check (id = (select auth.uid()));
create policy "Read own roles or admin" on public.user_roles for select to authenticated
  using (user_id = (select auth.uid()) or (select public.has_role((select auth.uid()), 'admin')));

-- ---------- seller_profiles ----------
create table public.seller_profiles (
  id uuid primary key default gen_random_uuid(),
  user_id uuid unique references public.profiles(id) on delete cascade,
  shop_name text not null,
  bio text not null default '',
  location text not null default '',
  is_active boolean not null default true,
  created_at timestamptz not null default now()
);
grant select on public.seller_profiles to anon, authenticated;
grant update (shop_name, bio, location) on public.seller_profiles to authenticated;
grant all on public.seller_profiles to service_role;
alter table public.seller_profiles enable row level security;
create policy "Public reads active shops" on public.seller_profiles for select to anon using (is_active);
create policy "Read active, own or admin shops" on public.seller_profiles for select to authenticated
  using (is_active or user_id = (select auth.uid()) or (select public.has_role((select auth.uid()), 'admin')));
create policy "Update own shop" on public.seller_profiles for update to authenticated
  using (user_id = (select auth.uid())) with check (user_id = (select auth.uid()));

create or replace function public.my_seller_ids()
returns setof uuid language sql stable security definer set search_path = public as $$
  select id from public.seller_profiles where user_id = auth.uid()
$$;
revoke execute on function public.my_seller_ids() from public, anon;
grant execute on function public.my_seller_ids() to authenticated, service_role;

-- ---------- categories ----------
create table public.categories (
  id uuid primary key default gen_random_uuid(),
  name text not null,
  slug text not null unique,
  description text not null default '',
  image_url text,
  sort_order integer not null default 0
);
grant select on public.categories to anon, authenticated;
grant all on public.categories to service_role;
alter table public.categories enable row level security;
create policy "Anyone reads categories" on public.categories for select to anon, authenticated using (true);

-- ---------- products ----------
create table public.products (
  id uuid primary key default gen_random_uuid(),
  seller_id uuid not null references public.seller_profiles(id) on delete cascade,
  category_id uuid not null references public.categories(id),
  name text not null,
  description text not null default '',
  price_cents integer not null check (price_cents > 0),
  stock integer not null default 0 check (stock >= 0),
  is_active boolean not null default true,
  is_featured boolean not null default false,
  rating_avg numeric(3,2) not null default 0,
  rating_count integer not null default 0,
  sold_count integer not null default 0,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);
create index products_seller_id_idx on public.products (seller_id);
create index products_category_id_idx on public.products (category_id);
create index products_created_at_idx on public.products (created_at desc);
grant select on public.products to anon, authenticated;
grant insert (seller_id, category_id, name, description, price_cents, stock, is_active) on public.products to authenticated;
grant update (category_id, name, description, price_cents, stock, is_active, updated_at) on public.products to authenticated;
grant delete on public.products to authenticated;
grant all on public.products to service_role;
alter table public.products enable row level security;
create policy "Public reads active products" on public.products for select to anon
  using (is_active and seller_id in (select id from public.seller_profiles where is_active));
create policy "Read active, own or admin products" on public.products for select to authenticated
  using (
    (is_active and seller_id in (select id from public.seller_profiles where is_active))
    or seller_id in (select public.my_seller_ids())
    or (select public.has_role((select auth.uid()), 'admin'))
  );
create policy "Sellers add own products" on public.products for insert to authenticated
  with check (seller_id in (select id from public.seller_profiles where user_id = (select auth.uid()) and is_active));
create policy "Sellers and admins edit products" on public.products for update to authenticated
  using (seller_id in (select public.my_seller_ids()) or (select public.has_role((select auth.uid()), 'admin')))
  with check (seller_id in (select public.my_seller_ids()) or (select public.has_role((select auth.uid()), 'admin')));
create policy "Sellers and admins delete products" on public.products for delete to authenticated
  using (seller_id in (select public.my_seller_ids()) or (select public.has_role((select auth.uid()), 'admin')));

-- ---------- product_images ----------
create table public.product_images (
  id uuid primary key default gen_random_uuid(),
  product_id uuid not null references public.products(id) on delete cascade,
  url text not null,
  position integer not null default 0,
  created_at timestamptz not null default now()
);
create index product_images_product_id_idx on public.product_images (product_id, position);
grant select on public.product_images to anon, authenticated;
grant insert, update, delete on public.product_images to authenticated;
grant all on public.product_images to service_role;
alter table public.product_images enable row level security;
create policy "Anyone reads product images" on public.product_images for select to anon, authenticated using (true);
create policy "Owners add product images" on public.product_images for insert to authenticated
  with check (product_id in (select id from public.products where seller_id in (select public.my_seller_ids()))
    or (select public.has_role((select auth.uid()), 'admin')));
create policy "Owners edit product images" on public.product_images for update to authenticated
  using (product_id in (select id from public.products where seller_id in (select public.my_seller_ids()))
    or (select public.has_role((select auth.uid()), 'admin')))
  with check (product_id in (select id from public.products where seller_id in (select public.my_seller_ids()))
    or (select public.has_role((select auth.uid()), 'admin')));
create policy "Owners delete product images" on public.product_images for delete to authenticated
  using (product_id in (select id from public.products where seller_id in (select public.my_seller_ids()))
    or (select public.has_role((select auth.uid()), 'admin')));

-- ---------- carts ----------
create table public.carts (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null unique references public.profiles(id) on delete cascade,
  created_at timestamptz not null default now()
);
grant select, insert, delete on public.carts to authenticated;
grant all on public.carts to service_role;
alter table public.carts enable row level security;
create policy "Own cart select" on public.carts for select to authenticated using (user_id = (select auth.uid()));
create policy "Own cart insert" on public.carts for insert to authenticated with check (user_id = (select auth.uid()));
create policy "Own cart delete" on public.carts for delete to authenticated using (user_id = (select auth.uid()));

create table public.cart_items (
  id uuid primary key default gen_random_uuid(),
  cart_id uuid not null references public.carts(id) on delete cascade,
  product_id uuid not null references public.products(id) on delete cascade,
  quantity integer not null default 1 check (quantity > 0),
  created_at timestamptz not null default now(),
  unique (cart_id, product_id)
);
create index cart_items_product_id_idx on public.cart_items (product_id);
grant select, insert, delete on public.cart_items to authenticated;
grant update (quantity) on public.cart_items to authenticated;
grant all on public.cart_items to service_role;
alter table public.cart_items enable row level security;
create policy "Own cart items select" on public.cart_items for select to authenticated
  using (cart_id in (select id from public.carts where user_id = (select auth.uid())));
create policy "Own cart items insert" on public.cart_items for insert to authenticated
  with check (cart_id in (select id from public.carts where user_id = (select auth.uid())));
create policy "Own cart items update" on public.cart_items for update to authenticated
  using (cart_id in (select id from public.carts where user_id = (select auth.uid())))
  with check (cart_id in (select id from public.carts where user_id = (select auth.uid())));
create policy "Own cart items delete" on public.cart_items for delete to authenticated
  using (cart_id in (select id from public.carts where user_id = (select auth.uid())));

-- ---------- orders ----------
create table public.orders (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references public.profiles(id) on delete cascade,
  status public.order_status not null default 'pending',
  total_cents integer not null,
  shipping_name text not null,
  shipping_phone text not null,
  shipping_address text not null,
  shipping_city text not null,
  shipping_postal_code text not null,
  shipping_country text not null,
  payment_method text not null default 'demo',
  notes text,
  created_at timestamptz not null default now()
);
create index orders_user_id_idx on public.orders (user_id, created_at desc);
grant select on public.orders to authenticated;
grant all on public.orders to service_role;
alter table public.orders enable row level security;

create table public.order_items (
  id uuid primary key default gen_random_uuid(),
  order_id uuid not null references public.orders(id) on delete cascade,
  product_id uuid references public.products(id) on delete set null,
  seller_id uuid references public.seller_profiles(id) on delete set null,
  customer_id uuid not null,
  product_name text not null,
  product_image text,
  unit_price_cents integer not null,
  quantity integer not null check (quantity > 0),
  status public.order_status not null default 'pending',
  created_at timestamptz not null default now()
);
create index order_items_order_id_idx on public.order_items (order_id);
create index order_items_seller_id_idx on public.order_items (seller_id, created_at desc);
create index order_items_customer_id_idx on public.order_items (customer_id);
create index order_items_product_id_idx on public.order_items (product_id);
grant select on public.order_items to authenticated;
grant all on public.order_items to service_role;
alter table public.order_items enable row level security;
create policy "Customers, sellers and admins read order items" on public.order_items for select to authenticated
  using (customer_id = (select auth.uid())
    or seller_id in (select public.my_seller_ids())
    or (select public.has_role((select auth.uid()), 'admin')));
create policy "Customers, sellers and admins read orders" on public.orders for select to authenticated
  using (user_id = (select auth.uid())
    or (select public.has_role((select auth.uid()), 'admin'))
    or id in (select order_id from public.order_items where seller_id in (select public.my_seller_ids())));

-- ---------- reviews ----------
create table public.reviews (
  id uuid primary key default gen_random_uuid(),
  product_id uuid not null references public.products(id) on delete cascade,
  user_id uuid references public.profiles(id) on delete cascade,
  author_name text not null default 'Customer',
  rating integer not null check (rating between 1 and 5),
  comment text not null default '',
  created_at timestamptz not null default now(),
  unique (product_id, user_id)
);
create index reviews_product_id_idx on public.reviews (product_id, created_at desc);
create index reviews_user_id_idx on public.reviews (user_id);
grant select on public.reviews to anon, authenticated;
grant insert (product_id, user_id, rating, comment) on public.reviews to authenticated;
grant update (rating, comment) on public.reviews to authenticated;
grant delete on public.reviews to authenticated;
grant all on public.reviews to service_role;
alter table public.reviews enable row level security;
create policy "Anyone reads reviews" on public.reviews for select to anon, authenticated using (true);
create policy "Write own review" on public.reviews for insert to authenticated with check (user_id = (select auth.uid()));
create policy "Edit own review" on public.reviews for update to authenticated
  using (user_id = (select auth.uid())) with check (user_id = (select auth.uid()));
create policy "Delete own review or admin" on public.reviews for delete to authenticated
  using (user_id = (select auth.uid()) or (select public.has_role((select auth.uid()), 'admin')));

create or replace function public.set_review_author()
returns trigger language plpgsql security definer set search_path = public as $$
begin
  if new.user_id is not null then
    select coalesce(nullif(trim(full_name), ''), 'Customer') into new.author_name
    from public.profiles where id = new.user_id;
    new.author_name := coalesce(new.author_name, 'Customer');
  end if;
  return new;
end $$;
create trigger reviews_set_author before insert on public.reviews
  for each row execute function public.set_review_author();

create or replace function public.refresh_product_rating()
returns trigger language plpgsql security definer set search_path = public as $$
declare _pid uuid := coalesce(new.product_id, old.product_id);
begin
  update public.products p set
    rating_avg = coalesce((select round(avg(rating)::numeric, 2) from public.reviews where product_id = _pid), 0),
    rating_count = (select count(*) from public.reviews where product_id = _pid)
  where p.id = _pid;
  return null;
end $$;
create trigger reviews_refresh_rating after insert or update or delete on public.reviews
  for each row execute function public.refresh_product_rating();

-- ---------- contact messages ----------
create table public.contact_messages (
  id uuid primary key default gen_random_uuid(),
  name text not null,
  email text not null,
  subject text not null default '',
  message text not null,
  is_read boolean not null default false,
  created_at timestamptz not null default now()
);
grant insert on public.contact_messages to anon, authenticated;
grant select, update, delete on public.contact_messages to authenticated;
grant all on public.contact_messages to service_role;
alter table public.contact_messages enable row level security;
create policy "Anyone can send a message" on public.contact_messages for insert to anon, authenticated with check (true);
create policy "Admins read messages" on public.contact_messages for select to authenticated
  using ((select public.has_role((select auth.uid()), 'admin')));
create policy "Admins update messages" on public.contact_messages for update to authenticated
  using ((select public.has_role((select auth.uid()), 'admin')))
  with check ((select public.has_role((select auth.uid()), 'admin')));
create policy "Admins delete messages" on public.contact_messages for delete to authenticated
  using ((select public.has_role((select auth.uid()), 'admin')));

-- ---------- signup ----------
create or replace function public.handle_new_user()
returns trigger language plpgsql security definer set search_path = public as $$
declare
  _name text := coalesce(new.raw_user_meta_data->>'full_name', new.raw_user_meta_data->>'name', '');
  _shop text := nullif(trim(coalesce(new.raw_user_meta_data->>'shop_name', '')), '');
begin
  insert into public.profiles (id, email, full_name) values (new.id, new.email, _name)
    on conflict (id) do nothing;
  insert into public.user_roles (user_id, role) values (new.id, 'customer')
    on conflict do nothing;
  if new.raw_user_meta_data->>'account_type' = 'seller' then
    insert into public.user_roles (user_id, role) values (new.id, 'seller') on conflict do nothing;
    insert into public.seller_profiles (user_id, shop_name)
      values (new.id, left(coalesce(_shop, nullif(trim(_name), ''), 'My Crochet Shop'), 80))
      on conflict (user_id) do nothing;
  end if;
  return new;
end $$;
create trigger on_auth_user_created after insert on auth.users
  for each row execute function public.handle_new_user();

-- ---------- actions ----------
create or replace function public.become_seller(_shop_name text, _bio text default '', _location text default '')
returns uuid language plpgsql security definer set search_path = public as $$
declare _uid uuid := auth.uid(); _id uuid;
begin
  if _uid is null then raise exception 'Please sign in first'; end if;
  if length(trim(coalesce(_shop_name, ''))) < 2 then raise exception 'Please enter a shop name'; end if;
  insert into public.user_roles (user_id, role) values (_uid, 'seller') on conflict do nothing;
  insert into public.seller_profiles (user_id, shop_name, bio, location)
    values (_uid, left(trim(_shop_name), 80), left(coalesce(_bio, ''), 1000), left(coalesce(_location, ''), 120))
    on conflict (user_id) do update set shop_name = excluded.shop_name
    returning id into _id;
  return _id;
end $$;

create or replace function public.add_to_cart(_product_id uuid, _quantity integer default 1)
returns void language plpgsql security definer set search_path = public as $$
declare _uid uuid := auth.uid(); _cart uuid; _stock integer; _current integer;
begin
  if _uid is null then raise exception 'Please sign in first'; end if;
  if _quantity is null or _quantity < 1 then raise exception 'Quantity must be at least 1'; end if;
  select p.stock into _stock from public.products p
    join public.seller_profiles s on s.id = p.seller_id
    where p.id = _product_id and p.is_active and s.is_active;
  if _stock is null then raise exception 'This product is not available'; end if;
  insert into public.carts (user_id) values (_uid) on conflict (user_id) do nothing;
  select id into _cart from public.carts where user_id = _uid;
  select quantity into _current from public.cart_items where cart_id = _cart and product_id = _product_id;
  if coalesce(_current, 0) + _quantity > _stock then
    raise exception 'Only % left in stock', _stock;
  end if;
  insert into public.cart_items (cart_id, product_id, quantity) values (_cart, _product_id, _quantity)
    on conflict (cart_id, product_id) do update set quantity = public.cart_items.quantity + excluded.quantity;
end $$;

create or replace function public.place_order(
  _shipping_name text, _shipping_phone text, _shipping_address text,
  _shipping_city text, _shipping_postal_code text, _shipping_country text, _notes text default null
) returns uuid language plpgsql security definer set search_path = public as $$
declare _uid uuid := auth.uid(); _cart uuid; _order uuid; _total integer := 0; _r record; _count integer := 0;
begin
  if _uid is null then raise exception 'Please sign in first'; end if;
  if length(trim(coalesce(_shipping_name, ''))) = 0 or length(trim(coalesce(_shipping_phone, ''))) = 0
     or length(trim(coalesce(_shipping_address, ''))) = 0 or length(trim(coalesce(_shipping_city, ''))) = 0
     or length(trim(coalesce(_shipping_postal_code, ''))) = 0 or length(trim(coalesce(_shipping_country, ''))) = 0 then
    raise exception 'Please fill in all delivery details';
  end if;
  select id into _cart from public.carts where user_id = _uid;
  if _cart is null then raise exception 'Your cart is empty'; end if;

  for _r in
    select ci.quantity, p.id as product_id, p.name, p.price_cents, p.stock, p.is_active, s.is_active as seller_active
    from public.cart_items ci
    join public.products p on p.id = ci.product_id
    join public.seller_profiles s on s.id = p.seller_id
    where ci.cart_id = _cart
    for update of p
  loop
    _count := _count + 1;
    if not _r.is_active or not _r.seller_active then
      raise exception '"%" is no longer available', _r.name;
    end if;
    if _r.stock < _r.quantity then
      raise exception 'Only % of "%" left in stock', _r.stock, _r.name;
    end if;
    _total := _total + _r.price_cents * _r.quantity;
  end loop;
  if _count = 0 then raise exception 'Your cart is empty'; end if;

  insert into public.orders (user_id, total_cents, shipping_name, shipping_phone, shipping_address,
      shipping_city, shipping_postal_code, shipping_country, notes)
    values (_uid, _total, trim(_shipping_name), trim(_shipping_phone), trim(_shipping_address),
      trim(_shipping_city), trim(_shipping_postal_code), trim(_shipping_country), nullif(trim(coalesce(_notes, '')), ''))
    returning id into _order;

  insert into public.order_items (order_id, product_id, seller_id, customer_id, product_name, product_image, unit_price_cents, quantity)
    select _order, p.id, p.seller_id, _uid, p.name,
      (select url from public.product_images pi where pi.product_id = p.id order by position limit 1),
      p.price_cents, ci.quantity
    from public.cart_items ci join public.products p on p.id = ci.product_id
    where ci.cart_id = _cart;

  update public.products p set stock = p.stock - ci.quantity, sold_count = p.sold_count + ci.quantity
    from public.cart_items ci where ci.cart_id = _cart and ci.product_id = p.id;

  delete from public.cart_items where cart_id = _cart;
  return _order;
end $$;

create or replace function public.update_order_item_status(_item_id uuid, _status public.order_status)
returns void language plpgsql security definer set search_path = public as $$
declare _uid uuid := auth.uid(); _item public.order_items; _distinct integer; _only public.order_status;
begin
  if _uid is null then raise exception 'Please sign in first'; end if;
  select * into _item from public.order_items where id = _item_id for update;
  if _item.id is null then raise exception 'Order item not found'; end if;
  if not (public.has_role(_uid, 'admin')
      or exists (select 1 from public.seller_profiles where id = _item.seller_id and user_id = _uid)) then
    raise exception 'You cannot update this order';
  end if;
  if _item.status = _status then return; end if;
  if _item.product_id is not null then
    if _status = 'cancelled' then
      update public.products set stock = stock + _item.quantity, sold_count = greatest(sold_count - _item.quantity, 0)
        where id = _item.product_id;
    elsif _item.status = 'cancelled' then
      update public.products set stock = greatest(stock - _item.quantity, 0), sold_count = sold_count + _item.quantity
        where id = _item.product_id;
    end if;
  end if;
  update public.order_items set status = _status where id = _item_id;
  select count(distinct status), min(status) into _distinct, _only from public.order_items where order_id = _item.order_id;
  update public.orders set status = case when _distinct = 1 then _only else 'processing' end where id = _item.order_id;
end $$;

create or replace function public.admin_set_role(_user_id uuid, _role public.app_role, _enabled boolean)
returns void language plpgsql security definer set search_path = public as $$
declare _uid uuid := auth.uid(); _name text;
begin
  if _uid is null or not public.has_role(_uid, 'admin') then raise exception 'Admins only'; end if;
  if _role = 'customer' then raise exception 'Every account keeps the customer role'; end if;
  if _user_id = _uid and _role = 'admin' and not _enabled then
    raise exception 'You cannot remove your own admin role';
  end if;
  if _enabled then
    insert into public.user_roles (user_id, role) values (_user_id, _role) on conflict do nothing;
    if _role = 'seller' then
      select coalesce(nullif(trim(full_name), ''), 'New') into _name from public.profiles where id = _user_id;
      insert into public.seller_profiles (user_id, shop_name) values (_user_id, coalesce(_name, 'New') || '''s Shop')
        on conflict (user_id) do update set is_active = true;
    end if;
  else
    delete from public.user_roles where user_id = _user_id and role = _role;
    if _role = 'seller' then
      update public.seller_profiles set is_active = false where user_id = _user_id;
    end if;
  end if;
end $$;

create or replace function public.admin_set_seller_active(_seller_id uuid, _active boolean)
returns void language plpgsql security definer set search_path = public as $$
begin
  if auth.uid() is null or not public.has_role(auth.uid(), 'admin') then raise exception 'Admins only'; end if;
  update public.seller_profiles set is_active = _active where id = _seller_id;
end $$;

create or replace function public.admin_set_product_featured(_product_id uuid, _featured boolean)
returns void language plpgsql security definer set search_path = public as $$
begin
  if auth.uid() is null or not public.has_role(auth.uid(), 'admin') then raise exception 'Admins only'; end if;
  update public.products set is_featured = _featured where id = _product_id;
end $$;

create or replace function public.admin_stats()
returns json language plpgsql stable security definer set search_path = public as $$
begin
  if auth.uid() is null or not public.has_role(auth.uid(), 'admin') then raise exception 'Admins only'; end if;
  return json_build_object(
    'users', (select count(*) from public.profiles),
    'sellers', (select count(*) from public.seller_profiles),
    'products', (select count(*) from public.products),
    'orders', (select count(*) from public.orders),
    'revenue_cents', (select coalesce(sum(unit_price_cents * quantity), 0) from public.order_items where status <> 'cancelled'),
    'unread_messages', (select count(*) from public.contact_messages where not is_read)
  );
end $$;

create or replace function public.seller_stats()
returns json language sql stable security definer set search_path = public as $$
  select json_build_object(
    'products', (select count(*) from public.products where seller_id in (select public.my_seller_ids())),
    'low_stock', (select count(*) from public.products where seller_id in (select public.my_seller_ids()) and stock < 5),
    'order_items', (select count(*) from public.order_items where seller_id in (select public.my_seller_ids())),
    'pending_items', (select count(*) from public.order_items where seller_id in (select public.my_seller_ids()) and status in ('pending', 'processing')),
    'revenue_cents', (select coalesce(sum(unit_price_cents * quantity), 0) from public.order_items
        where seller_id in (select public.my_seller_ids()) and status <> 'cancelled')
  )
$$;

revoke execute on function public.become_seller(text, text, text) from public, anon;
revoke execute on function public.add_to_cart(uuid, integer) from public, anon;
revoke execute on function public.place_order(text, text, text, text, text, text, text) from public, anon;
revoke execute on function public.update_order_item_status(uuid, public.order_status) from public, anon;
revoke execute on function public.admin_set_role(uuid, public.app_role, boolean) from public, anon;
revoke execute on function public.admin_set_seller_active(uuid, boolean) from public, anon;
revoke execute on function public.admin_set_product_featured(uuid, boolean) from public, anon;
revoke execute on function public.admin_stats() from public, anon;
revoke execute on function public.seller_stats() from public, anon;
revoke execute on function public.handle_new_user() from public, anon, authenticated;
revoke execute on function public.set_review_author() from public, anon, authenticated;
revoke execute on function public.refresh_product_rating() from public, anon, authenticated;
grant execute on function public.become_seller(text, text, text) to authenticated;
grant execute on function public.add_to_cart(uuid, integer) to authenticated;
grant execute on function public.place_order(text, text, text, text, text, text, text) to authenticated;
grant execute on function public.update_order_item_status(uuid, public.order_status) to authenticated;
grant execute on function public.admin_set_role(uuid, public.app_role, boolean) to authenticated;
grant execute on function public.admin_set_seller_active(uuid, boolean) to authenticated;
grant execute on function public.admin_set_product_featured(uuid, boolean) to authenticated;
grant execute on function public.admin_stats() to authenticated;
grant execute on function public.seller_stats() to authenticated;

-- ---------- storage: product photos ----------
create policy "Sellers upload product photos" on storage.objects for insert to authenticated
  with check (bucket_id = 'product-images' and (storage.foldername(name))[1] = (select auth.uid())::text);
create policy "Sellers delete own product photos" on storage.objects for delete to authenticated
  using (bucket_id = 'product-images' and (storage.foldername(name))[1] = (select auth.uid())::text);
