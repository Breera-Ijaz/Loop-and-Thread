-- ---------- site settings ----------
create table public.site_settings (
  id boolean primary key default true check (id),
  marketplace_name text not null default 'Loop & Thread',
  tagline text not null default 'Handmade crochet marketplace',
  contact_email text not null default '',
  contact_phone text not null default '',
  contact_address text not null default '',
  currency_label text not null default 'Rs.' check (currency_label in ('Rs.', 'PKR')),
  low_stock_threshold integer not null default 5 check (low_stock_threshold between 0 and 1000),
  updated_at timestamptz not null default now()
);
grant select on public.site_settings to anon, authenticated;
grant update (marketplace_name, tagline, contact_email, contact_phone, contact_address, currency_label, low_stock_threshold, updated_at)
  on public.site_settings to authenticated;
grant all on public.site_settings to service_role;
alter table public.site_settings enable row level security;
create policy "Anyone reads settings" on public.site_settings for select to anon, authenticated using (true);
create policy "Admins update settings" on public.site_settings for update to authenticated
  using ((select public.has_role((select auth.uid()), 'admin')))
  with check ((select public.has_role((select auth.uid()), 'admin')));
insert into public.site_settings (id, contact_email, contact_phone, contact_address)
  values (true, 'hello@loopandthread.example', '0300-0000000', 'Lahore, Pakistan');

-- ---------- admin invites (read only by database functions) ----------
create table public.admin_invites (
  email text primary key,
  created_at timestamptz not null default now()
);
grant all on public.admin_invites to service_role;
alter table public.admin_invites enable row level security;

-- ---------- profiles ----------
alter table public.profiles add column is_active boolean not null default true;
alter table public.profiles alter column country set default 'Pakistan';

create or replace function public.is_active_user()
returns boolean language sql stable security definer set search_path = public as $$
  select coalesce((select is_active from public.profiles where id = auth.uid()), false)
$$;
revoke execute on function public.is_active_user() from public, anon;
grant execute on function public.is_active_user() to authenticated, service_role;

-- ---------- addresses ----------
create table public.addresses (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references public.profiles(id) on delete cascade,
  full_name text not null,
  phone text not null,
  address_line text not null,
  city text not null,
  postal_code text not null default '',
  country text not null default 'Pakistan',
  is_default boolean not null default true,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);
create index addresses_user_id_idx on public.addresses (user_id);
create unique index addresses_one_default_idx on public.addresses (user_id) where is_default;
grant select, insert, update, delete on public.addresses to authenticated;
grant all on public.addresses to service_role;
alter table public.addresses enable row level security;
create policy "Read own addresses or admin" on public.addresses for select to authenticated
  using (user_id = (select auth.uid()) or (select public.has_role((select auth.uid()), 'admin')));
create policy "Add own addresses" on public.addresses for insert to authenticated
  with check (user_id = (select auth.uid()));
create policy "Edit own addresses" on public.addresses for update to authenticated
  using (user_id = (select auth.uid())) with check (user_id = (select auth.uid()));
create policy "Delete own addresses" on public.addresses for delete to authenticated
  using (user_id = (select auth.uid()));

-- ---------- sellers ----------
alter table public.seller_profiles add column status text not null default 'approved'
  check (status in ('pending', 'approved', 'rejected', 'suspended'));

-- ---------- products ----------
alter table public.products add column is_approved boolean not null default true;

create or replace function public.products_guard_approval()
returns trigger language plpgsql security definer set search_path = public as $$
begin
  if auth.uid() is null or public.has_role(auth.uid(), 'admin') then return new; end if;
  if tg_op = 'INSERT' then new.is_approved := false; else new.is_approved := old.is_approved; end if;
  return new;
end $$;
revoke execute on function public.products_guard_approval() from public, anon, authenticated;
create trigger products_guard_approval before insert or update on public.products
  for each row execute function public.products_guard_approval();

drop policy "Public reads active products" on public.products;
drop policy "Read active, own or admin products" on public.products;
drop policy "Sellers add own products" on public.products;
create policy "Public reads published products" on public.products for select to anon
  using (is_active and is_approved and seller_id in (select id from public.seller_profiles where is_active));
create policy "Read published, own or admin products" on public.products for select to authenticated
  using (
    (is_active and is_approved and seller_id in (select id from public.seller_profiles where is_active))
    or seller_id in (select public.my_seller_ids())
    or (select public.has_role((select auth.uid()), 'admin'))
  );
create policy "Sellers and admins add products" on public.products for insert to authenticated
  with check (
    seller_id in (select id from public.seller_profiles where user_id = (select auth.uid()) and is_active)
    or (select public.has_role((select auth.uid()), 'admin'))
  );

-- ---------- categories ----------
grant insert, update, delete on public.categories to authenticated;
create policy "Admins add categories" on public.categories for insert to authenticated
  with check ((select public.has_role((select auth.uid()), 'admin')));
create policy "Admins edit categories" on public.categories for update to authenticated
  using ((select public.has_role((select auth.uid()), 'admin')))
  with check ((select public.has_role((select auth.uid()), 'admin')));
create policy "Admins delete categories" on public.categories for delete to authenticated
  using ((select public.has_role((select auth.uid()), 'admin')));

-- ---------- reviews ----------
alter table public.reviews add column is_hidden boolean not null default false;
drop policy "Anyone reads reviews" on public.reviews;
drop policy "Write own review" on public.reviews;
create policy "Public reads visible reviews" on public.reviews for select to anon using (not is_hidden);
create policy "Read visible, own or admin reviews" on public.reviews for select to authenticated
  using (not is_hidden or user_id = (select auth.uid()) or (select public.has_role((select auth.uid()), 'admin')));
create policy "Write own review" on public.reviews for insert to authenticated
  with check (user_id = (select auth.uid()) and (select public.is_active_user()));

create or replace function public.refresh_product_rating()
returns trigger language plpgsql security definer set search_path = public as $$
declare _pid uuid := coalesce(new.product_id, old.product_id);
begin
  update public.products p set
    rating_avg = coalesce((select round(avg(rating)::numeric, 2) from public.reviews where product_id = _pid and not is_hidden), 0),
    rating_count = (select count(*) from public.reviews where product_id = _pid and not is_hidden)
  where p.id = _pid;
  return null;
end $$;

-- ---------- orders ----------
alter table public.orders alter column payment_method set default 'cod';
alter table public.orders alter column shipping_country set default 'Pakistan';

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
  if exists (select 1 from public.admin_invites where email = lower(new.email)) then
    insert into public.user_roles (user_id, role) values (new.id, 'admin') on conflict do nothing;
  end if;
  if new.raw_user_meta_data->>'account_type' = 'seller' then
    insert into public.user_roles (user_id, role) values (new.id, 'seller') on conflict do nothing;
    insert into public.seller_profiles (user_id, shop_name, is_active, status)
      values (new.id, left(coalesce(_shop, nullif(trim(_name), ''), 'My Crochet Shop'), 80), false, 'pending')
      on conflict (user_id) do nothing;
  end if;
  return new;
end $$;

-- ---------- actions ----------
create or replace function public.become_seller(_shop_name text, _bio text default '', _location text default '')
returns uuid language plpgsql security definer set search_path = public as $$
declare _uid uuid := auth.uid(); _id uuid;
begin
  if _uid is null then raise exception 'Please sign in first'; end if;
  if not public.is_active_user() then raise exception 'Your account is deactivated'; end if;
  if length(trim(coalesce(_shop_name, ''))) < 2 then raise exception 'Please enter a shop name'; end if;
  insert into public.user_roles (user_id, role) values (_uid, 'seller') on conflict do nothing;
  insert into public.seller_profiles (user_id, shop_name, bio, location, is_active, status)
    values (_uid, left(trim(_shop_name), 80), left(coalesce(_bio, ''), 1000), left(coalesce(_location, ''), 120), false, 'pending')
    on conflict (user_id) do update set
      shop_name = excluded.shop_name, bio = excluded.bio, location = excluded.location,
      status = case when public.seller_profiles.status = 'rejected' then 'pending' else public.seller_profiles.status end
    returning id into _id;
  return _id;
end $$;

create or replace function public.add_to_cart(_product_id uuid, _quantity integer default 1)
returns void language plpgsql security definer set search_path = public as $$
declare _uid uuid := auth.uid(); _cart uuid; _stock integer; _current integer;
begin
  if _uid is null then raise exception 'Please sign in first'; end if;
  if not public.is_active_user() then raise exception 'Your account is deactivated'; end if;
  if _quantity is null or _quantity < 1 then raise exception 'Quantity must be at least 1'; end if;
  select p.stock into _stock from public.products p
    join public.seller_profiles s on s.id = p.seller_id
    where p.id = _product_id and p.is_active and p.is_approved and s.is_active;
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
declare
  _uid uuid := auth.uid(); _cart uuid; _order uuid; _total integer := 0; _r record; _count integer := 0;
  _phone text := regexp_replace(coalesce(_shipping_phone, ''), '[\s-]', '', 'g');
  _postal text := trim(coalesce(_shipping_postal_code, ''));
begin
  if _uid is null then raise exception 'Please sign in first'; end if;
  if not public.is_active_user() then raise exception 'Your account is deactivated'; end if;
  if length(trim(coalesce(_shipping_name, ''))) = 0 or length(trim(coalesce(_shipping_address, ''))) = 0
     or length(trim(coalesce(_shipping_city, ''))) = 0 then
    raise exception 'Please fill in all delivery details';
  end if;
  if _phone !~ '^(\+92|0)3[0-9]{9}$' then
    raise exception 'Please enter a Pakistani mobile number, such as 0300-1234567';
  end if;
  select id into _cart from public.carts where user_id = _uid;
  if _cart is null then raise exception 'Your cart is empty'; end if;

  for _r in
    select ci.quantity, p.id as product_id, p.name, p.price_cents, p.stock, p.is_active, p.is_approved, s.is_active as seller_active
    from public.cart_items ci
    join public.products p on p.id = ci.product_id
    join public.seller_profiles s on s.id = p.seller_id
    where ci.cart_id = _cart
    for update of p
  loop
    _count := _count + 1;
    if not _r.is_active or not _r.is_approved or not _r.seller_active then
      raise exception '"%" is no longer available', _r.name;
    end if;
    if _r.stock < _r.quantity then
      raise exception 'Only % of "%" left in stock', _r.stock, _r.name;
    end if;
    _total := _total + _r.price_cents * _r.quantity;
  end loop;
  if _count = 0 then raise exception 'Your cart is empty'; end if;

  insert into public.orders (user_id, total_cents, shipping_name, shipping_phone, shipping_address,
      shipping_city, shipping_postal_code, shipping_country, payment_method, notes)
    values (_uid, _total, trim(_shipping_name), _phone, trim(_shipping_address),
      trim(_shipping_city), _postal, 'Pakistan', 'cod', nullif(trim(coalesce(_notes, '')), ''))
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

  update public.addresses set full_name = trim(_shipping_name), phone = _phone, address_line = trim(_shipping_address),
      city = trim(_shipping_city), postal_code = _postal, country = 'Pakistan', updated_at = now()
    where user_id = _uid and is_default;
  if not found then
    insert into public.addresses (user_id, full_name, phone, address_line, city, postal_code)
      values (_uid, trim(_shipping_name), _phone, trim(_shipping_address), trim(_shipping_city), _postal);
  end if;
  return _order;
end $$;

create or replace function public.admin_set_order_status(_order_id uuid, _status public.order_status)
returns void language plpgsql security definer set search_path = public as $$
declare _item public.order_items;
begin
  if auth.uid() is null or not public.has_role(auth.uid(), 'admin') then raise exception 'Admins only'; end if;
  if not exists (select 1 from public.orders where id = _order_id) then raise exception 'Order not found'; end if;
  for _item in select * from public.order_items where order_id = _order_id for update loop
    if _item.status <> _status then
      if _item.product_id is not null then
        if _status = 'cancelled' then
          update public.products set stock = stock + _item.quantity, sold_count = greatest(sold_count - _item.quantity, 0)
            where id = _item.product_id;
        elsif _item.status = 'cancelled' then
          update public.products set stock = greatest(stock - _item.quantity, 0), sold_count = sold_count + _item.quantity
            where id = _item.product_id;
        end if;
      end if;
      update public.order_items set status = _status where id = _item.id;
    end if;
  end loop;
  update public.orders set status = _status where id = _order_id;
end $$;

create or replace function public.admin_set_user_active(_user_id uuid, _active boolean)
returns void language plpgsql security definer set search_path = public as $$
begin
  if auth.uid() is null or not public.has_role(auth.uid(), 'admin') then raise exception 'Admins only'; end if;
  if _user_id = auth.uid() then raise exception 'You cannot deactivate your own account'; end if;
  update public.profiles set is_active = _active, updated_at = now() where id = _user_id;
  if not found then raise exception 'Account not found'; end if;
  if not _active then
    update public.seller_profiles set is_active = false, status = 'suspended'
      where user_id = _user_id and status = 'approved';
  end if;
end $$;

create or replace function public.admin_set_seller_status(_seller_id uuid, _status text)
returns void language plpgsql security definer set search_path = public as $$
declare _owner uuid;
begin
  if auth.uid() is null or not public.has_role(auth.uid(), 'admin') then raise exception 'Admins only'; end if;
  if _status not in ('pending', 'approved', 'rejected', 'suspended') then raise exception 'Unknown status'; end if;
  update public.seller_profiles set status = _status, is_active = (_status = 'approved')
    where id = _seller_id returning user_id into _owner;
  if not found then raise exception 'Shop not found'; end if;
  if _status = 'approved' and _owner is not null then
    insert into public.user_roles (user_id, role) values (_owner, 'seller') on conflict do nothing;
  end if;
end $$;

create or replace function public.admin_set_seller_active(_seller_id uuid, _active boolean)
returns void language plpgsql security definer set search_path = public as $$
begin
  if auth.uid() is null or not public.has_role(auth.uid(), 'admin') then raise exception 'Admins only'; end if;
  update public.seller_profiles set is_active = _active, status = case when _active then 'approved' else 'suspended' end
    where id = _seller_id;
end $$;

create or replace function public.admin_save_seller(
  _seller_id uuid, _shop_name text, _bio text default '', _location text default '', _owner_email text default null
) returns uuid language plpgsql security definer set search_path = public as $$
declare _owner uuid; _id uuid; _email text := nullif(lower(trim(coalesce(_owner_email, ''))), '');
begin
  if auth.uid() is null or not public.has_role(auth.uid(), 'admin') then raise exception 'Admins only'; end if;
  if length(trim(coalesce(_shop_name, ''))) < 2 then raise exception 'Please enter a shop name'; end if;
  if _seller_id is not null then
    update public.seller_profiles set shop_name = left(trim(_shop_name), 80), bio = left(coalesce(_bio, ''), 1000),
        location = left(coalesce(_location, ''), 120)
      where id = _seller_id returning id into _id;
    if _id is null then raise exception 'Shop not found'; end if;
    return _id;
  end if;
  if _email is not null then
    select id into _owner from public.profiles where lower(email) = _email;
    if _owner is null then raise exception 'No account uses that email yet. Ask the seller to sign up first.'; end if;
    if exists (select 1 from public.seller_profiles where user_id = _owner) then
      raise exception 'That account already has a shop';
    end if;
  end if;
  insert into public.seller_profiles (user_id, shop_name, bio, location, is_active, status)
    values (_owner, left(trim(_shop_name), 80), left(coalesce(_bio, ''), 1000), left(coalesce(_location, ''), 120), true, 'approved')
    returning id into _id;
  if _owner is not null then
    insert into public.user_roles (user_id, role) values (_owner, 'seller') on conflict do nothing;
  end if;
  return _id;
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
        on conflict (user_id) do update set is_active = true, status = 'approved';
    end if;
  else
    delete from public.user_roles where user_id = _user_id and role = _role;
    if _role = 'seller' then
      update public.seller_profiles set is_active = false, status = 'suspended' where user_id = _user_id;
    end if;
  end if;
end $$;

create or replace function public.admin_set_product_approved(_product_id uuid, _approved boolean)
returns void language plpgsql security definer set search_path = public as $$
begin
  if auth.uid() is null or not public.has_role(auth.uid(), 'admin') then raise exception 'Admins only'; end if;
  update public.products set is_approved = _approved where id = _product_id;
end $$;

create or replace function public.admin_set_review_hidden(_review_id uuid, _hidden boolean)
returns void language plpgsql security definer set search_path = public as $$
begin
  if auth.uid() is null or not public.has_role(auth.uid(), 'admin') then raise exception 'Admins only'; end if;
  update public.reviews set is_hidden = _hidden where id = _review_id;
end $$;

create or replace function public.admin_stats()
returns json language plpgsql stable security definer set search_path = public as $$
declare _low integer;
begin
  if auth.uid() is null or not public.has_role(auth.uid(), 'admin') then raise exception 'Admins only'; end if;
  select low_stock_threshold into _low from public.site_settings;
  return json_build_object(
    'users', (select count(*) from public.profiles),
    'customers', (select count(*) from public.profiles p
        where not exists (select 1 from public.user_roles r where r.user_id = p.id and r.role = 'admin')),
    'sellers', (select count(*) from public.seller_profiles),
    'pending_sellers', (select count(*) from public.seller_profiles where status = 'pending'),
    'products', (select count(*) from public.products),
    'pending_products', (select count(*) from public.products where not is_approved),
    'low_stock', (select count(*) from public.products where stock <= coalesce(_low, 5)),
    'orders', (select count(*) from public.orders),
    'revenue_cents', (select coalesce(sum(unit_price_cents * quantity), 0) from public.order_items where status <> 'cancelled'),
    'unread_messages', (select count(*) from public.contact_messages where not is_read)
  );
end $$;

revoke execute on function public.admin_set_order_status(uuid, public.order_status) from public, anon;
revoke execute on function public.admin_set_user_active(uuid, boolean) from public, anon;
revoke execute on function public.admin_set_seller_status(uuid, text) from public, anon;
revoke execute on function public.admin_save_seller(uuid, text, text, text, text) from public, anon;
revoke execute on function public.admin_set_product_approved(uuid, boolean) from public, anon;
revoke execute on function public.admin_set_review_hidden(uuid, boolean) from public, anon;
grant execute on function public.admin_set_order_status(uuid, public.order_status) to authenticated;
grant execute on function public.admin_set_user_active(uuid, boolean) to authenticated;
grant execute on function public.admin_set_seller_status(uuid, text) to authenticated;
grant execute on function public.admin_save_seller(uuid, text, text, text, text) to authenticated;
grant execute on function public.admin_set_product_approved(uuid, boolean) to authenticated;
grant execute on function public.admin_set_review_hidden(uuid, boolean) to authenticated;